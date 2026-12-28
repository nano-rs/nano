// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import {
  applyDrilldownTemplate,
  buildSearchUrl,
  extractDrilldownBaseQuery,
} from './drilldown';
import { findNextPosition } from './DashboardEditor';
import { checkOverlap } from './GridLayout';
import { Panel } from './Panel';
import { PanelEditor } from './PanelEditor';
import { QueryTestModal } from './QueryTestModal';
import { api } from '@/lib/api';
import type { Dashboard, LayoutItem, PanelConfig } from '@/lib/api/types';

vi.mock('@/hooks/use-capabilities', () => ({ useCapabilities: () => ({ capabilities: {} }) }));
vi.mock('@/contexts/AuthContext', () => {
  const auth = {
    hasPermission: () => true,
    hasAnyPermission: () => true,
    hasAllPermissions: () => true,
    user: { id: 'u1', name: 'Analyst', role: 'admin' },
  };
  return {
    useAuth: () => auth,
    useAuthOptional: () => auth,
  };
});
vi.mock('@/enterprise/hooks/use-melod-job', () => ({ useMelodJob: () => ({ start: vi.fn() }) }));
vi.mock('@/components/editor', () => ({
  QueryEditor: ({
    value,
    onChange,
    language,
  }: {
    value: string;
    onChange: (v: string) => void;
    language?: string;
  }) => (
    <textarea
      data-testid="mock-query-editor"
      data-language={language ?? 'npl'}
      value={value}
      onChange={(e) => onChange(e.target.value)}
    />
  ),
}));
vi.mock('@/components/search/DatasetSelector', () => ({ DatasetSelector: () => null }));
vi.mock('@/hooks/useSchemaFieldMap', () => ({
  useSchemaFieldMap: () => ({ isOcsf: true }),
  useIsOcsfOptional: () => true,
  useKnownSchemaFieldsOptional: () => undefined,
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

beforeEach(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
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
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('Drilldown base query extraction and template quoting', () => {
  it('preserves regex alternations and leading post-pipe | where filters', () => {
    expect(
      extractDrilldownBaseQuery('user.name=/admin|root/ | stats count by src_endpoint.ip'),
    ).toBe('user.name=/admin|root/');

    expect(
      extractDrilldownBaseQuery(
        'class_uid=3002 | where status_id = 2 | where user.name != "system" | stats count by user.name',
      ),
    ).toBe('class_uid=3002 | where status_id = 2 | where user.name != "system"');

    // Stops before | eval or | stats so post-aggregation | where is NOT carried.
    expect(
      extractDrilldownBaseQuery('class_uid=3002 | eval x = 1 | where x = 1 | stats count'),
    ).toBe('class_uid=3002');
    expect(
      extractDrilldownBaseQuery('class_uid=3002 | stats count by user.name | where count > 10'),
    ).toBe('class_uid=3002');

    // Never splits on pipes inside `[...]` subsearches.
    expect(
      extractDrilldownBaseQuery(
        'src_endpoint.ip IN [class_uid=4001 | table dst_endpoint.ip] | stats count by user.name',
      ),
    ).toBe('src_endpoint.ip IN [class_uid=4001 | table dst_endpoint.ip]');
  });

  it('prevents trailing // line comments from swallowing subsequent | where or template stages', () => {
    const extracted = extractDrilldownBaseQuery(
      'class_uid=3002 // auth failures\n| where status_id = 2 // failed only\n| where user.name != "svc"\n| stats count by user.name',
    );
    expect(extracted).toBe(
      'class_uid=3002 // auth failures\n| where status_id = 2 // failed only\n| where user.name != "svc"',
    );

    const url = buildSearchUrl([{ field: 'user.name', value: 'alice' }], {
      baseQuery: extracted,
      template: 'user.name=$value | head 50',
    });
    const q = new URLSearchParams(url.split('#')[1] ?? '').get('q') ?? '';
    expect(q).toBe(
      'class_uid=3002 // auth failures\nuser.name="alice" | where status_id = 2 // failed only\n| where user.name != "svc" | head 50',
    );

    const urlTrailingCommentInPipe = buildSearchUrl([{ field: 'user.name', value: 'alice' }], {
      baseQuery: 'class_uid=3002 | where status_id = 2 // keep failed',
      template: 'user.name=$value | head 25',
    });
    const q2 = new URLSearchParams(urlTrailingCommentInPipe.split('#')[1] ?? '').get('q') ?? '';
    expect(q2).toBe(
      'class_uid=3002 user.name="alice" | where status_id = 2 // keep failed\n| head 25',
    );
  });

  it('expands dashboard $variables and $value/$field in a single pass without double-substitution', () => {
    expect(
      applyDrilldownTemplate(
        'process.cmd_line=$needle user.name=$value',
        { field: 'user.name', value: 'alice' },
        { variables: { needle: '$value' }, definedVariableNames: ['needle'] },
      ),
    ).toBe('process.cmd_line="$value" user.name="alice"');

    // Empty dashboard variable drops its clause cleanly; reserved $value/$field stay bound to clicked datum.
    expect(
      applyDrilldownTemplate(
        'env=$env $field=$value',
        { field: 'user.name', value: '$needle' },
        {
          variables: { env: '', needle: 'prod', value: 'hijack', field: 'hijack' },
          definedVariableNames: ['env', 'needle', 'value', 'field'],
        },
      ),
    ).toBe('user.name="$needle"');
  });

  it('quotes unquoted $value with nplQuoted while preserving quoted "$value" templates', () => {
    expect(
      applyDrilldownTemplate('http_response.code=$value', {
        field: 'http_response.code',
        value: '500 Internal Error',
      }),
    ).toBe('http_response.code="500 Internal Error"');

    expect(
      applyDrilldownTemplate('$field="$value"', {
        field: 'user.name',
        value: 'alice',
      }),
    ).toBe('user.name="alice"');

    expect(
      applyDrilldownTemplate('$value_extra $value', {
        field: 'user.name',
        value: 'bob',
      }),
    ).toBe('$value_extra "bob"');
  });

  it('appends clicked filters before preserved | where stages in buildSearchUrl', () => {
    const url = buildSearchUrl([{ field: 'user.name', value: 'alice' }], {
      baseQuery: 'class_uid=3002 | where status_id = 2',
    });
    expect(decodeURIComponent(url)).toContain(
      'q=class_uid=3002+user.name="alice"+|+where+status_id+=+2',
    );
  });
});

describe('Layout placement (findNextPosition)', () => {
  it('never overlaps shorter panels in the last row', () => {
    const items: LayoutItem[] = [
      { i: 'tall', x: 0, y: 0, w: 6, h: 4 },
      { i: 'short', x: 6, y: 0, w: 6, h: 2 },
    ];
    const pos = findNextPosition(items, 12, 4, 3);
    const placed: LayoutItem = { i: 'new', x: pos.x, y: pos.y, w: 4, h: 3 };
    for (const existing of items) {
      expect(checkOverlap(placed, existing)).toBe(false);
    }
    // Should fit cleanly beneath the shorter panel at x=6, y=2.
    expect(pos).toEqual({ x: 6, y: 2 });
  });
});

function renderWithQueryClient(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const utils = render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
  return {
    ...utils,
    rerender: (nextUi: React.ReactElement) =>
      utils.rerender(<QueryClientProvider client={qc}>{nextUi}</QueryClientProvider>),
  };
}

describe('PanelEditor nano/spool SQL UX, config hygiene, and obs_metric preservation', () => {
  it('shows accurate DuckDB SQL guidance on nano/spool, switches editor language, and guards Fill opacity', async () => {
    const user = userEvent.setup();
    const onSave = vi.fn();
    renderWithQueryClient(
      <PanelEditor
        panel={{
          id: 'p1',
          title: 'SQL Panel',
          query: 'SELECT count(*) FROM ocsf_logs WHERE $__timeFilter(timestamp)',
          queryMode: 'sql',
          visualizationType: 'pie',
          visualizationConfig: { donut: false, showLabels: true },
          timeRangeMode: 'dashboard',
          drilldownEnabled: true,
        }}
        onSave={onSave}
        onCancel={vi.fn()}
      />,
    );

    expect(screen.getByTestId('mock-query-editor').getAttribute('data-language')).toBe('sql');
    expect(screen.getByText(/DuckDB on nano\/spool/i)).toBeTruthy();
    expect(screen.queryByText(/clickhouse only/i)).toBeNull();

    // Switch visualization type from pie -> area: stale pie keys must be pruned.
    await user.click(screen.getByRole('tab', { name: 'Visualization' }));
    await user.click(screen.getByTestId('viz-type-area'));

    // Clear Fill opacity input: must NOT save NaN.
    const opacityInput = screen.getByPlaceholderText('0.3');
    fireEvent.change(opacityInput, { target: { value: '' } });

    await user.click(screen.getByRole('button', { name: 'Update panel' }));
    expect(onSave).toHaveBeenCalledTimes(1);
    const saved = onSave.mock.calls[0][0] as PanelConfig;
    expect(saved.visualizationConfig).not.toHaveProperty('donut');
    expect(saved.visualizationConfig).not.toHaveProperty('showLabels');
    expect(saved.visualizationConfig.fillOpacity).toBeUndefined();
    expect(saved.drilldownEnabled).toBe(false);
  });

  it('preserves viz-specific config (e.g. thresholds) while comparing viz types and only prunes at save boundary', async () => {
    const user = userEvent.setup();
    const onSave = vi.fn();
    const thresholds = [{ value: 100, color: 'red' }];
    renderWithQueryClient(
      <PanelEditor
        panel={{
          id: 'sv1',
          title: 'Failed Logins',
          query: 'class_uid=3002 | stats count',
          queryMode: 'piped',
          visualizationType: 'single_value',
          visualizationConfig: { thresholds, unit: 'events' },
          timeRangeMode: 'dashboard',
          drilldownEnabled: true,
        }}
        onSave={onSave}
        onCancel={vi.fn()}
      />,
    );

    await user.click(screen.getByRole('tab', { name: 'Visualization' }));
    // Browse another viz type, then switch back to single_value before saving.
    await user.click(screen.getByTestId('viz-type-table'));
    await user.click(screen.getByTestId('viz-type-single_value'));

    await user.click(screen.getByRole('button', { name: 'Update panel' }));
    expect(onSave).toHaveBeenCalledTimes(1);
    const saved = onSave.mock.calls[0][0] as PanelConfig;
    expect(saved.visualizationConfig).toEqual({ thresholds, unit: 'events' });
  });

  it('preserves metricConfig and enables Save when editing an obs_metric panel', () => {
    const onSave = vi.fn();
    const metricConfig = {
      metric_name: 'http.server.duration',
      agg: 'avg' as const,
      viz: 'timeseries' as const,
      unit: 'ms',
    };
    renderWithQueryClient(
      <PanelEditor
        panel={{
          id: 'm1',
          title: 'API Latency',
          query: '',
          queryMode: 'piped',
          visualizationType: 'obs_metric',
          visualizationConfig: {},
          timeRangeMode: 'dashboard',
          drilldownEnabled: false,
          metricConfig,
        }}
        onSave={onSave}
        onCancel={vi.fn()}
      />,
    );

    const saveBtn = screen.getByRole('button', { name: 'Update panel' }) as HTMLButtonElement;
    expect(saveBtn.disabled).toBe(false);
    fireEvent.click(saveBtn);
    expect(onSave).toHaveBeenCalledWith(expect.objectContaining({ metricConfig }));
  });
});

describe('QueryTestModal cache bypass and stale result clearing', () => {
  it('passes bypass_cache=true and clears stale results when query changes', async () => {
    const spy = vi.spyOn(api, 'panelQuery').mockResolvedValue({
      results: [{ count: 7 }],
      total_count: 1,
      execution_time_ms: 12,
    });

    const { rerender } = renderWithQueryClient(
      <QueryTestModal
        open={true}
        onOpenChange={vi.fn()}
        query="class_uid=3002 | stats count"
        queryMode="piped"
        visualizationType="single_value"
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: /run preview/i }));
    await waitFor(() => expect(spy).toHaveBeenCalledTimes(1));
    expect(spy.mock.calls[0][0].bypass_cache).toBe(true);
    await screen.findByTestId('viz-single-value');

    // Changing the query clears the stale preview result immediately.
    rerender(
      <QueryTestModal
        open={true}
        onOpenChange={vi.fn()}
        query="class_uid=4001 | stats count"
        queryMode="piped"
        visualizationType="single_value"
      />,
    );
    expect(screen.queryByTestId('viz-single-value')).toBeNull();
  });
});

describe('Panel accessibility, fullscreen clearance, and skeletons', () => {
  it('adds focus-within:opacity-100 on panel actions, pr-12 on fullscreen header, and avoids scale-150 on loading', () => {
    const panelConfig: PanelConfig = {
      id: 'p1',
      title: 'Auth Timeline',
      query: 'class_uid=3002 | timechart count',
      queryMode: 'piped',
      visualizationType: 'timeline',
      visualizationConfig: {},
      timeRangeMode: 'dashboard',
      drilldownEnabled: true,
    };

    const { container } = render(
      <Panel
        config={panelConfig}
        data={{ status: 'loading' }}
        timeRange={{ type: 'preset', preset: 'Last 24 hours' }}
        isEditing={false}
        onRefresh={vi.fn()}
        hasRunOnce={true}
      />,
    );

    const menuBtn = screen.getByTestId('panel-menu');
    expect(menuBtn.parentElement?.className).toContain('focus-within:opacity-100');

    // Open fullscreen dialog while loading: header has pr-12 and skeleton has no scale-150.
    fireEvent.click(screen.getByTitle('Fullscreen'));
    const dialog = screen.getByRole('dialog');
    expect(dialog.innerHTML).toContain('pr-12');
    expect(dialog.innerHTML).not.toContain('scale-150');
    expect(container.querySelectorAll('.animate-pulse').length).toBeGreaterThan(0);
  });
});

describe('DashboardView autoRun mount, dashboard-switch panelData reset, and SQL/template drilldowns', () => {
  it('runs autoRun dashboards immediately and clears stale panelData on dashboard switch', async () => {
    const { DashboardView } = await import('@/pages/DashboardView');
    const dashA: Dashboard = {
      id: 'dash-a',
      name: 'AutoRun A',
      description: null,
      layout: {
        columns: 12,
        rowHeight: 80,
        autoRun: true,
        items: [{ i: 'shared_p1', x: 0, y: 0, w: 6, h: 3 }],
      },
      panels: [
        {
          id: 'shared_p1',
          title: 'Panel A',
          query: 'class_uid=3002 | stats count',
          queryMode: 'piped',
          visualizationType: 'single_value',
          visualizationConfig: {},
          timeRangeMode: 'dashboard',
          drilldownEnabled: true,
        },
      ],
      visibility: 'private',
      is_owner: true,
      created_at: '2026-12-27T00:00:00Z',
      updated_at: '2026-12-27T00:00:00Z',
    } as unknown as Dashboard;

    const dashB: Dashboard = {
      ...dashA,
      id: 'dash-b',
      name: 'Manual B',
      layout: {
        columns: 12,
        rowHeight: 80,
        autoRun: false,
        items: [{ i: 'shared_p1', x: 0, y: 0, w: 6, h: 3 }],
      },
      panels: [
        {
          ...dashA.panels[0],
          title: 'Panel B',
        },
      ],
    } as unknown as Dashboard;

    vi.spyOn(api, 'getDeploymentFlags').mockResolvedValue({
      air_gap: false,
      managed: false,
      storage_engine: 'clickhouse',
    });
    vi.spyOn(api, 'getDashboard').mockImplementation(async (id: string) =>
      id === 'dash-a' ? dashA : dashB,
    );
    const panelQuerySpy = vi.spyOn(api, 'panelQuery').mockResolvedValue({
      results: [{ count: 777 }],
      total_count: 1,
      execution_time_ms: 5,
    });

    const { BreadcrumbProvider } = await import('@/contexts/BreadcrumbContext');
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    let navFn: ((to: string) => void) | null = null;
    function NavHelper() {
      const loc = useLocation();
      return <div data-testid="loc">{loc.pathname}</div>;
    }
    const router = await import('react-router-dom');
    function NavTrigger() {
      const nav = router.useNavigate();
      navFn = nav;
      return null;
    }

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/dashboards/dash-a']}>
          <BreadcrumbProvider>
            <NavTrigger />
            <NavHelper />
            <Routes>
              <Route path="/dashboards/:id" element={<DashboardView />} />
            </Routes>
          </BreadcrumbProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    // autoRun: true MUST fire quickly (well under the 1500ms fallback timer).
    await waitFor(() => expect(panelQuerySpy).toHaveBeenCalledTimes(1), { timeout: 600 });
    await waitFor(() => expect(screen.getByTestId('viz-single-value').textContent).toBe('777'));

    // Navigate in-place to dash-b (autoRun: false, same panel id 'shared_p1'):
    // stale panelData (777) MUST be cleared and NO query fired until Run is clicked.
    await act(async () => {
      navFn!('/dashboards/dash-b');
    });
    await screen.findByText('Manual B');
    expect(screen.queryByText('777')).toBeNull();
    expect(panelQuerySpy).toHaveBeenCalledTimes(1);
  });

  it('substitutes dashboard $variables into drilldownTemplate and disables drilldown on SQL panels', async () => {
    const { DashboardView } = await import('@/pages/DashboardView');
    const dash: Dashboard = {
      id: 'dash-drill',
      name: 'Drilldown Test',
      description: null,
      layout: {
        columns: 12,
        rowHeight: 80,
        autoRun: true,
        variables: [
          { name: 'env', label: 'Env', type: 'text', defaultValue: 'prod' },
          { name: 'needle', label: 'Needle', type: 'text', defaultValue: '$value' },
        ],
        items: [
          { i: 'piped_tbl', x: 0, y: 0, w: 6, h: 3 },
          { i: 'sql_tbl', x: 6, y: 0, w: 6, h: 3 },
        ],
      },
      panels: [
        {
          id: 'piped_tbl',
          title: 'Piped Table',
          query: 'class_uid=3002 | stats count by user.name',
          queryMode: 'piped',
          visualizationType: 'table',
          visualizationConfig: {},
          timeRangeMode: 'dashboard',
          drilldownEnabled: true,
          drilldownTemplate: 'env=$env process.cmd_line=$needle user.name=$value',
        },
        {
          id: 'sql_tbl',
          title: 'SQL Table',
          query: 'SELECT user_alias, count(*) AS cnt FROM ocsf_logs GROUP BY 1',
          queryMode: 'sql',
          visualizationType: 'table',
          visualizationConfig: {},
          timeRangeMode: 'dashboard',
          drilldownEnabled: true,
        },
      ],
      visibility: 'private',
      is_owner: true,
      created_at: '2026-12-27T00:00:00Z',
      updated_at: '2026-12-27T00:00:00Z',
    } as unknown as Dashboard;

    vi.spyOn(api, 'getDeploymentFlags').mockResolvedValue({
      air_gap: false,
      managed: false,
      storage_engine: 'clickhouse',
    });
    vi.spyOn(api, 'getDashboard').mockResolvedValue(dash);
    vi.spyOn(api, 'panelQuery').mockImplementation(async (req) => ({
      results: req.query_mode === 'sql'
        ? [{ user_alias: 'sql-row-user', cnt: 3 }]
        : [{ 'user.name': 'alice smith', count: 9 }],
      total_count: 1,
      execution_time_ms: 4,
    }));

    const { BreadcrumbProvider } = await import('@/contexts/BreadcrumbContext');
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    let lastLocation = '';
    function LocationCapture() {
      const loc = useLocation();
      lastLocation = `${loc.pathname}${loc.hash}`;
      return null;
    }

    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/dashboards/dash-drill']}>
          <BreadcrumbProvider>
            <LocationCapture />
            <Routes>
              <Route path="/dashboards/:id" element={<DashboardView />} />
              <Route path="/search" element={<div data-testid="search-page" />} />
            </Routes>
          </BreadcrumbProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    // Wait for both panels to render their rows.
    const sqlCell = await screen.findByText('sql-row-user');
    const pipedCell = await screen.findByText('alice smith');

    // Clicking the SQL table row must NOT navigate to /search (broken nPL drilldown disabled).
    fireEvent.click(sqlCell);
    expect(screen.queryByTestId('search-page')).toBeNull();
    expect(lastLocation).toBe('/dashboards/dash-drill');

    // Clicking the piped table row MUST substitute $env AND quote $value cleanly!
    fireEvent.click(pipedCell);
    await screen.findByTestId('search-page');
    const hashParams = new URLSearchParams(lastLocation.split('#')[1] ?? '');
    const drilledQuery = hashParams.get('q') ?? '';
    expect(drilledQuery).toContain('env="prod"');
    expect(drilledQuery).toContain('process.cmd_line="$value"');
    expect(drilledQuery).toContain('user.name="alice smith"');
  });
});
