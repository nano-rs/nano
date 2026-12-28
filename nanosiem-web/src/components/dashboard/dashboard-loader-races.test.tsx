// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Dashboard, PanelConfig, PanelQueryRequest, PanelQueryResponse, BatchPanelQueryRequest, BatchPanelQueryResponse } from '@/lib/api/types';

import { api } from '@/lib/api';

const mock = vi.hoisted(() => ({
  dashboard: null as unknown as Dashboard,
  panelQuery: vi.fn<(req: PanelQueryRequest) => Promise<PanelQueryResponse>>(),
  batchPanelQuery: vi.fn<(req: BatchPanelQueryRequest) => Promise<BatchPanelQueryResponse>>(),
}));

vi.mock('@/hooks/useRecentlyViewedDashboards', () => ({
  useRecentlyViewedDashboards: () => ({
    recentDashboardIds: [],
    addRecentDashboard: vi.fn(),
    removeRecentDashboard: vi.fn(),
  }),
}));

vi.mock('@/hooks/useRecentActivity', () => ({
  useRecordActivity: () => ({ recordView: vi.fn() }),
}));

vi.mock('@/contexts/AuthContext', () => {
  const auth = {
    hasPermission: () => true,
    hasAnyPermission: () => true,
    hasAllPermissions: () => true,
    user: { id: 'analyst-1', name: 'Analyst', role: 'admin' },
  };
  return {
    useAuth: () => auth,
    useAuthOptional: () => auth,
  };
});

vi.mock('@/components/dashboard/GridLayout', () => ({
  compactLayout: (items: unknown[]) => items,
  GridLayout: ({
    panels,
    renderPanel,
  }: {
    panels: PanelConfig[];
    renderPanel: (panel: PanelConfig) => React.ReactNode;
  }) => (
    <div data-testid="grid">
      {panels.map((panel) => (
        <div key={panel.id}>{renderPanel(panel)}</div>
      ))}
    </div>
  ),
}));

vi.mock('@/components/dashboard/VisualizationRenderer', () => ({
  VisualizationRenderer: ({ data }: { data: Record<string, unknown>[] }) => (
    <div data-testid="viz-value">{JSON.stringify(data)}</div>
  ),
}));

vi.mock('@/components/ui/date-time-range-picker', () => ({
  DateTimeRangePicker: ({
    onChange,
  }: {
    onChange: (val: { type: 'relative'; preset: string }) => void;
  }) => (
    <button
      type="button"
      data-testid="bump-time-range"
      onClick={() => onChange({ type: 'relative', preset: '7d' })}
    >
      Change range
    </button>
  ),
}));

import { BreadcrumbProvider } from '@/contexts/BreadcrumbContext';
import { DashboardView } from '@/pages/DashboardView';
import { DashboardEditor } from './DashboardEditor';

function deferred<T>() {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeKpiDashboard(): Dashboard {
  return {
    id: 'dash-wave3',
    name: 'Wave 3 KPIs',
    description: null,
    layout: {
      columns: 12,
      rowHeight: 80,
      autoRun: false,
      items: [
        { i: 'kpi_a', x: 0, y: 0, w: 4, h: 3 },
        { i: 'kpi_b', x: 4, y: 0, w: 4, h: 3 },
      ],
    },
    panels: [
      {
        id: 'kpi_a',
        title: 'KPI A',
        query: 'class_uid=1007 | stats count()',
        queryMode: 'piped',
        visualizationType: 'single_value',
        visualizationConfig: {},
        timeRangeMode: 'dashboard',
        drilldownEnabled: false,
      },
      {
        id: 'kpi_b',
        title: 'KPI B',
        query: 'class_uid=3002 | stats count()',
        queryMode: 'piped',
        visualizationType: 'single_value',
        visualizationConfig: {},
        timeRangeMode: 'dashboard',
        drilldownEnabled: false,
      },
    ],
    visibility: 'public',
    is_owner: true,
    owner_name: 'Analyst',
    created_at: '2026-12-15T00:00:00Z',
    updated_at: '2026-12-15T00:00:00Z',
  } as unknown as Dashboard;
}

beforeEach(() => {
  mock.dashboard = makeKpiDashboard();
  mock.panelQuery.mockReset();
  mock.batchPanelQuery.mockReset();
  vi.spyOn(api, 'getDeploymentFlags').mockResolvedValue({
    air_gap: false,
    managed: false,
    storage_engine: 'nanostore',
  });
  vi.spyOn(api, 'getDashboard').mockImplementation(async () => mock.dashboard);
  vi.spyOn(api, 'panelQuery').mockImplementation((req) => mock.panelQuery(req));
  vi.spyOn(api, 'batchPanelQuery').mockImplementation((req) => mock.batchPanelQuery(req));
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
    dispatchEvent: () => false,
  }));
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  // Report every observed panel as intersecting asynchronously (matching browser IO timing,
  // after parent commit effects clear stale visibility state on dashboard mount).
  vi.stubGlobal(
    'IntersectionObserver',
    class {
      cb: IntersectionObserverCallback;
      constructor(cb: IntersectionObserverCallback) {
        this.cb = cb;
      }
      observe(el: Element) {
        queueMicrotask(() => {
          this.cb(
            [{ isIntersecting: true, target: el } as IntersectionObserverEntry],
            this as unknown as IntersectionObserver,
          );
        });
      }
      unobserve() {}
      disconnect() {}
      takeRecords() {
        return [];
      }
    },
  );
  Element.prototype.scrollIntoView = () => {};
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('DashboardView & DashboardEditor Wave 3 race & fallback guards (P1 #5, P1 #6, P2 #10)', () => {
  it('DashboardView recovers KPI panels on 404 batch fallback even when paramsEpoch advances mid-flight', async () => {
    const firstBatch = deferred<BatchPanelQueryResponse>();
    mock.batchPanelQuery.mockImplementationOnce(() => firstBatch.promise);
    mock.panelQuery.mockImplementation(async (req) => ({
      results: [{ count: req.query.includes('1007') ? 111 : 222 }],
      total_count: 1,
      execution_time_ms: 5,
    }));

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/dashboards/dash-wave3']}>
          <BreadcrumbProvider>
            <Routes>
              <Route path="/dashboards/:id" element={<DashboardView />} />
            </Routes>
          </BreadcrumbProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await screen.findByText('Wave 3 KPIs');
    // Allow deployment flags (`storage_engine: 'nanostore'`) to hydrate into React Query.
    await waitFor(() => expect(client.getQueryData(['system', 'deployment'])).toBeTruthy());

    // Click Run -> fires batchPanelQuery for kpi_a + kpi_b (epoch 1).
    const runBtn = screen.getByTestId('dashboard-run');
    fireEvent.click(runBtn);
    await waitFor(() => expect(mock.batchPanelQuery).toHaveBeenCalledTimes(1));

    // Bump paramsEpoch mid-flight (epoch 2) by changing the dashboard time range while
    // `firstBatch` is still pending — both panels are in `inFlightPanels`, so epoch 2
    // marks them in `pendingReload` and returns immediately. Then `firstBatch` rejects
    // with HTTP 404 (rolling upgrade N-1 pod).
    fireEvent.click(screen.getByTestId('bump-time-range'));
    act(() => {
      firstBatch.reject({ status: 404, code: 'NOT_FOUND', message: 'Not Found' });
    });

    // Both KPI cards MUST fall back cleanly to individual panelQuery (with the latest
    // time range) and render their data instead of stranding in 'loading'.
    await waitFor(() => {
      const rendered = screen.getAllByTestId('viz-value').map(el => el.textContent);
      expect(rendered).toContain(JSON.stringify([{ count: 111 }]));
      expect(rendered).toContain(JSON.stringify([{ count: 222 }]));
    });
    expect(mock.panelQuery).toHaveBeenCalledTimes(2);
  });

  it('DashboardEditor discards stale panel responses so older slow fetches never overwrite newer results', async () => {
    const slowFirst = deferred<PanelQueryResponse>();
    const fastSecond = deferred<PanelQueryResponse>();
    let callCount = 0;
    mock.panelQuery.mockImplementation(() => {
      callCount += 1;
      return callCount === 1 ? slowFirst.promise : fastSecond.promise;
    });

    const singlePanelDash: Dashboard = {
      ...makeKpiDashboard(),
      layout: {
        columns: 12,
        rowHeight: 80,
        items: [{ i: 'p_race', x: 0, y: 0, w: 6, h: 4 }],
      },
      panels: [
        {
          id: 'p_race',
          title: 'Race Panel',
          query: '* | stats count()',
          queryMode: 'piped',
          visualizationType: 'table',
          visualizationConfig: {},
          timeRangeMode: 'dashboard',
          drilldownEnabled: false,
        },
      ],
    };

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <DashboardEditor
            dashboard={singlePanelDash}
            onSave={() => {}}
            onCancel={() => {}}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    // Mount fires fetch #1 (slowFirst).
    await waitFor(() => expect(mock.panelQuery).toHaveBeenCalledTimes(1));

    // Trigger fetch #2 on the same panel via a time-range change while fetch #1 is still in flight.
    fireEvent.click(screen.getByTestId('bump-time-range'));
    await waitFor(() => expect(mock.panelQuery).toHaveBeenCalledTimes(2));

    // Resolve fetch #2 FIRST with fresh data (`42`).
    await act(async () => {
      fastSecond.resolve({
        results: [{ count: 42 }],
        total_count: 1,
        execution_time_ms: 2,
      });
      await Promise.resolve();
    });
    await waitFor(() => {
      expect(screen.getByTestId('viz-value').textContent).toBe(JSON.stringify([{ count: 42 }]));
    });

    // Now resolve the slower stale fetch #1 (`999`): it MUST be discarded!
    await act(async () => {
      slowFirst.resolve({
        results: [{ count: 999 }],
        total_count: 1,
        execution_time_ms: 200,
      });
      await Promise.resolve();
    });
    expect(screen.getByTestId('viz-value').textContent).toBe(JSON.stringify([{ count: 42 }]));
  });

  it('DashboardView commits succeeded batch peers immediately and retries per-panel 429 via single-panel panelQuery (P2-15)', async () => {
    const retryDeferred = deferred<PanelQueryResponse>();
    mock.batchPanelQuery.mockResolvedValueOnce({
      results: [
        {
          panel_id: 'kpi_a',
          response: {
            results: [{ count: 101 }],
            total_count: 1,
            execution_time_ms: 4,
          },
        },
        {
          panel_id: 'kpi_b',
          error: {
            status: 429,
            code: 'TOO_MANY_REQUESTS',
            message: 'Admission limit reached',
          },
        },
      ],
      execution_time_ms: 8,
    });
    mock.panelQuery.mockImplementationOnce(() => retryDeferred.promise);

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/dashboards/dash-wave3']}>
          <BreadcrumbProvider>
            <Routes>
              <Route path="/dashboards/:id" element={<DashboardView />} />
            </Routes>
          </BreadcrumbProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await screen.findByText('Wave 3 KPIs');
    await waitFor(() => expect(client.getQueryData(['system', 'deployment'])).toBeTruthy());

    fireEvent.click(screen.getByTestId('dashboard-run'));

    // Succeeded peer `kpi_a` MUST render immediately BEFORE `kpi_b`'s retry completes!
    await waitFor(() => {
      expect(screen.getAllByTestId('viz-value').map(el => el.textContent)).toEqual([
        JSON.stringify([{ count: 101 }]),
      ]);
    });
    // And `kpi_b` MUST have been routed to single-panel `panelQuery` (wrapping `retryOn429`),
    // NOT committed as a permanent error!
    await waitFor(() => expect(mock.panelQuery).toHaveBeenCalledTimes(1));
    expect(mock.panelQuery.mock.calls[0][0].query).toContain('3002');
    expect(screen.queryByText('Admission limit reached')).toBeNull();

    // Resolving the single-panel retry renders `kpi_b` cleanly.
    await act(async () => {
      retryDeferred.resolve({
        results: [{ count: 202 }],
        total_count: 1,
        execution_time_ms: 6,
      });
      await Promise.resolve();
    });
    await waitFor(() => {
      const rendered = screen.getAllByTestId('viz-value').map(el => el.textContent);
      expect(rendered).toContain(JSON.stringify([{ count: 101 }]));
      expect(rendered).toContain(JSON.stringify([{ count: 202 }]));
    });
  });

  it('DashboardView toolbar Refresh passes bypass_cache=true on both batchPanelQuery and panelQuery (P2-16)', async () => {
    const base = makeKpiDashboard();
    mock.dashboard = {
      ...base,
      layout: {
        ...base.layout,
        items: [
          ...base.layout.items,
          { i: 'table_c', x: 0, y: 3, w: 12, h: 4 },
        ],
      },
      panels: [
        ...base.panels,
        {
          id: 'table_c',
          title: 'Events Table',
          query: 'class_uid=4003 | stats count by query.hostname',
          queryMode: 'piped',
          visualizationType: 'table',
          visualizationConfig: {},
          timeRangeMode: 'dashboard',
          drilldownEnabled: false,
        },
      ],
    };
    mock.batchPanelQuery.mockImplementation(async (req) => ({
      results: req.panels.map((p) => ({
        panel_id: p.panel_id,
        response: { results: [{ count: 1 }], total_count: 1, execution_time_ms: 2 },
      })),
      execution_time_ms: 4,
    }));
    mock.panelQuery.mockResolvedValue({
      results: [{ hostname: 'example.com', count: 1 }],
      total_count: 1,
      execution_time_ms: 3,
    });

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/dashboards/dash-wave3']}>
          <BreadcrumbProvider>
            <Routes>
              <Route path="/dashboards/:id" element={<DashboardView />} />
            </Routes>
          </BreadcrumbProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await screen.findByText('Wave 3 KPIs');
    await waitFor(() => expect(client.getQueryData(['system', 'deployment'])).toBeTruthy());

    // 1. Initial Run uses normal cached load (`bypass_cache: false`).
    const btn = screen.getByTestId('dashboard-run');
    fireEvent.click(btn);
    await waitFor(() => {
      expect(mock.batchPanelQuery).toHaveBeenCalledTimes(1);
      expect(mock.panelQuery).toHaveBeenCalledTimes(1);
    });
    expect(mock.batchPanelQuery.mock.calls[0][0].panels.every(p => p.bypass_cache === false)).toBe(true);
    expect(mock.panelQuery.mock.calls[0][0].bypass_cache).toBe(false);

    // 2. Subsequent manual Refresh MUST pass `bypass_cache: true` on BOTH batch and single queries!
    await waitFor(() => expect((btn as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(btn);
    await waitFor(() => {
      expect(mock.batchPanelQuery).toHaveBeenCalledTimes(2);
      expect(mock.panelQuery).toHaveBeenCalledTimes(2);
    });
    expect(mock.batchPanelQuery.mock.calls[1][0].panels.every(p => p.bypass_cache === true)).toBe(true);
    expect(mock.panelQuery.mock.calls[1][0].bypass_cache).toBe(true);
  });

  it('DashboardEditor commits succeeded batch peers immediately and retries per-panel 429 via single-panel panelQuery (P2-15)', async () => {
    const retryDeferred = deferred<PanelQueryResponse>();
    mock.batchPanelQuery.mockResolvedValueOnce({
      results: [
        {
          panel_id: 'kpi_a',
          response: {
            results: [{ count: 303 }],
            total_count: 1,
            execution_time_ms: 4,
          },
        },
        {
          panel_id: 'kpi_b',
          error: {
            status: 429,
            code: 'TOO_MANY_REQUESTS',
            message: 'Admission limit reached',
          },
        },
      ],
      execution_time_ms: 8,
    });
    mock.panelQuery.mockImplementationOnce(() => retryDeferred.promise);

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    // Pre-populate deployment flags in cache so DashboardEditor's mount effect reads `nanostore` immediately.
    client.setQueryData(['system', 'deployment'], {
      air_gap: false,
      managed: false,
      storage_engine: 'nanostore',
    });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <DashboardEditor
            dashboard={makeKpiDashboard()}
            onSave={() => {}}
            onCancel={() => {}}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(screen.getAllByTestId('viz-value').map(el => el.textContent)).toEqual([
        JSON.stringify([{ count: 303 }]),
      ]);
    });
    await waitFor(() => expect(mock.panelQuery).toHaveBeenCalledTimes(1));
    expect(mock.panelQuery.mock.calls[0][0].query).toContain('3002');

    await act(async () => {
      retryDeferred.resolve({
        results: [{ count: 404 }],
        total_count: 1,
        execution_time_ms: 5,
      });
      await Promise.resolve();
    });
    await waitFor(() => {
      const rendered = screen.getAllByTestId('viz-value').map(el => el.textContent);
      expect(rendered).toContain(JSON.stringify([{ count: 303 }]));
      expect(rendered).toContain(JSON.stringify([{ count: 404 }]));
    });
  });

  it('DashboardView preserves bypass_cache=true for off-screen panels scrolled into view after manual Refresh (P3 #5)', async () => {
    // Capture IntersectionObserver callbacks per observed element so `table_offscreen`
    // starts hidden and scrolls into view only AFTER the user clicks toolbar Refresh.
    const observers: Array<{ el: Element; cb: IntersectionObserverCallback }> = [];
    vi.stubGlobal(
      'IntersectionObserver',
      class {
        cb: IntersectionObserverCallback;
        constructor(cb: IntersectionObserverCallback) {
          this.cb = cb;
        }
        observe(el: Element) {
          observers.push({ el, cb: this.cb });
          const isOffscreen = el.textContent?.includes('Offscreen Table');
          queueMicrotask(() => {
            this.cb(
              [{ isIntersecting: !isOffscreen, target: el } as IntersectionObserverEntry],
              this as unknown as IntersectionObserver,
            );
          });
        }
        unobserve() {}
        disconnect() {}
        takeRecords() {
          return [];
        }
      },
    );

    const base = makeKpiDashboard();
    mock.dashboard = {
      ...base,
      layout: {
        ...base.layout,
        items: [
          ...base.layout.items,
          { i: 'table_offscreen', x: 0, y: 12, w: 12, h: 4 },
        ],
      },
      panels: [
        ...base.panels,
        {
          id: 'table_offscreen',
          title: 'Offscreen Table',
          query: 'class_uid=4003 | stats count',
          queryMode: 'piped',
          visualizationType: 'table',
          visualizationConfig: {},
          timeRangeMode: 'dashboard',
          drilldownEnabled: false,
        },
      ],
    };
    mock.batchPanelQuery.mockImplementation(async (req) => ({
      results: req.panels.map((p) => ({
        panel_id: p.panel_id,
        response: { results: [{ count: 1 }], total_count: 1, execution_time_ms: 2 },
      })),
      execution_time_ms: 4,
    }));
    mock.panelQuery.mockResolvedValue({
      results: [{ count: 77 }],
      total_count: 1,
      execution_time_ms: 3,
    });

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/dashboards/dash-wave3']}>
          <BreadcrumbProvider>
            <Routes>
              <Route path="/dashboards/:id" element={<DashboardView />} />
            </Routes>
          </BreadcrumbProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await screen.findByText('Wave 3 KPIs');
    await waitFor(() => expect(client.getQueryData(['system', 'deployment'])).toBeTruthy());

    // 1. Click Run (only visible KPI panels load; offscreen table stays lazy).
    const btn = screen.getByTestId('dashboard-run');
    fireEvent.click(btn);
    await waitFor(() => expect(mock.batchPanelQuery).toHaveBeenCalledTimes(1));
    expect(mock.panelQuery).toHaveBeenCalledTimes(0);

    // 2. Click manual Refresh -> bumps epoch & records bypassCacheEpochRef.
    await waitFor(() => expect((btn as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(btn);
    await waitFor(() => expect(mock.batchPanelQuery).toHaveBeenCalledTimes(2));

    // 3. Now scroll the off-screen table into view -> MUST load with `bypass_cache: true`!
    const offscreenObs = observers.find(({ el }) => el.textContent?.includes('Offscreen Table'));
    expect(offscreenObs).toBeTruthy();
    act(() => {
      offscreenObs!.cb(
        [{ isIntersecting: true, target: offscreenObs!.el } as IntersectionObserverEntry],
        {} as IntersectionObserver,
      );
    });
    await waitFor(() => expect(mock.panelQuery).toHaveBeenCalledTimes(1));
    expect(mock.panelQuery.mock.calls[0][0].bypass_cache).toBe(true);
  });

  it('DashboardView loads query variables before Run, avoids render-storm refetches as panels settle, and substitutes SQL panels with SQL escaping (NAN-6252)', async () => {
    const base = makeKpiDashboard();
    mock.dashboard = {
      ...base,
      layout: {
        columns: 12,
        rowHeight: 80,
        autoRun: false,
        variables: [
          {
            name: 'source',
            label: 'Log Source',
            type: 'query',
            query: '* | stats count() by metadata.log_source | table metadata.log_source',
            queryField: 'metadata.log_source',
          },
          {
            name: 'user',
            label: 'User',
            type: 'text',
          },
        ],
        items: [
          { i: 'npl_panel', x: 0, y: 0, w: 6, h: 4 },
          { i: 'sql_panel', x: 6, y: 0, w: 6, h: 4 },
        ],
      },
      panels: [
        {
          id: 'npl_panel',
          title: 'nPL Auth',
          query: 'class_uid=3002 AND (user.name=$user OR actor.user.name=$user) | stats count()',
          queryMode: 'piped',
          visualizationType: 'table',
          visualizationConfig: {},
          timeRangeMode: 'dashboard',
          drilldownEnabled: false,
        },
        {
          id: 'sql_panel',
          title: 'SQL Auth',
          query: `SELECT count() FROM ocsf_logs WHERE $__timeFilter(timestamp) AND "user.name" = '$user'`,
          queryMode: 'sql',
          visualizationType: 'table',
          visualizationConfig: {},
          timeRangeMode: 'dashboard',
          drilldownEnabled: false,
        },
      ],
    };

    const varQueries: PanelQueryRequest[] = [];
    const panelQueries: PanelQueryRequest[] = [];
    mock.panelQuery.mockImplementation(async (req) => {
      if (req.query.includes('table metadata.log_source')) {
        varQueries.push(req);
        return {
          results: [{ 'metadata.log_source': '' }, { 'metadata.log_source': 'windows_sysmon' }],
          total_count: 2,
          execution_time_ms: 2,
        };
      }
      panelQueries.push(req);
      return {
        results: [{ count: 42 }],
        total_count: 1,
        execution_time_ms: 5,
      };
    });

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/dashboards/dash-wave3']}>
          <BreadcrumbProvider>
            <Routes>
              <Route path="/dashboards/:id" element={<DashboardView />} />
            </Routes>
          </BreadcrumbProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await screen.findByText('Wave 3 KPIs');
    // Wait for deployment flags (`storage_engine: 'nanostore'` -> DuckDB SQL dialect) to hydrate.
    await waitFor(() => expect(client.getQueryData(['system', 'deployment'])).toBeTruthy());
    // 1. Query variable MUST populate on mount even while `!hasRunOnce`, while 0 panels fire.
    await waitFor(() => expect(varQueries).toHaveLength(1));
    expect(panelQueries).toHaveLength(0);

    // 2. Typing into a text variable + blurring commits the value WITHOUT flipping hasRunOnce prematurely.
    const userInput = screen.getByRole('textbox');
    fireEvent.change(userInput, { target: { value: `CORP\\O'Brien` } });
    fireEvent.blur(userInput);
    await new Promise((r) => setTimeout(r, 20));
    expect(panelQueries).toHaveLength(0);
    expect(screen.getByTestId('dashboard-run').textContent).toContain('Run');

    // 3. Clicking Run executes both panels with mode-appropriate substitution (DuckDB SQL vs nPL).
    fireEvent.click(screen.getByTestId('dashboard-run'));
    await waitFor(() => expect(panelQueries).toHaveLength(2));

    const nplReq = panelQueries.find((q) => q.query_mode === 'piped');
    const sqlReq = panelQueries.find((q) => q.query_mode === 'sql');
    expect(nplReq?.query).toBe(
      `class_uid=3002 AND (user.name="CORP\\\\O'Brien" OR actor.user.name="CORP\\\\O'Brien") | stats count()`,
    );
    // On nano/spool (DuckDB), backslashes MUST stay single (`CORP\O''Brien`), NOT doubled!
    expect(sqlReq?.query).toBe(
      `SELECT count() FROM ocsf_logs WHERE $__timeFilter(timestamp) AND "user.name" = 'CORP\\O''Brien'`,
    );

    // 4. Both panels settling & re-rendering DashboardView MUST NOT re-fire the query variable!
    await waitFor(() => expect(screen.getAllByTestId('viz-value')).toHaveLength(2));
    await new Promise((r) => setTimeout(r, 20));
    expect(varQueries).toHaveLength(1);
  });
});
