// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
//
// NAN-6321: a clicked field a search cannot name (a `p95 latency` column) adds no
// filter and the page says so, but only when that field would be in a search term.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { PanelConfig } from '@/lib/api/types';

const mock = vi.hoisted(() => ({
  filters: [] as Array<{ field: string; value: string }>,
  toast: Object.assign(vi.fn(), { warning: vi.fn(), success: vi.fn(), error: vi.fn(), info: vi.fn() }),
}));

vi.mock('sonner', async (importOriginal) => ({ ...(await importOriginal<Record<string, unknown>>()), toast: mock.toast }));
vi.mock('@/hooks/useRecentlyViewedDashboards', () => ({
  useRecentlyViewedDashboards: () => ({ recentDashboardIds: [], addRecentDashboard: vi.fn(), removeRecentDashboard: vi.fn() }),
}));
vi.mock('@/hooks/useRecentActivity', () => ({ useRecordActivity: () => ({ recordView: vi.fn() }) }));
vi.mock('@/contexts/AuthContext', () => {
  const auth = {
    hasPermission: () => true, hasAnyPermission: () => true, hasAllPermissions: () => true,
    user: { id: 'me', name: 'Analyst' },
  };
  return { useAuth: () => auth, useAuthOptional: () => auth };
});
vi.mock('@/components/dashboard/GridLayout', () => ({
  compactLayout: (items: unknown[]) => items,
  GridLayout: ({ panels, renderPanel }: { panels: PanelConfig[]; renderPanel: (p: PanelConfig) => React.ReactNode }) => (
    <>{panels.map((p) => <div key={p.id}>{renderPanel(p)}</div>)}</>
  ),
}));
vi.mock('@/components/dashboard/Panel', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  Panel: ({ onDrilldown }: { onDrilldown?: (payload: unknown) => void }) => (
    <button onClick={() => onDrilldown?.({ filters: mock.filters })}>drill</button>
  ),
}));

import { api } from '@/lib/api';
import { BreadcrumbProvider } from '@/contexts/BreadcrumbContext';
import { DashboardView } from '@/pages/DashboardView';

const BAD = { field: 'p95 latency', value: '10' };
const GOOD = { field: 'user.name', value: 'alice' };

let query: string | null = null;
function SearchPage() {
  query = new URLSearchParams(useLocation().hash.slice(1)).get('q');
  return null;
}

/** Click a panel; the query of the search it opened, or `null` when it stayed. */
async function drill(filters: typeof mock.filters, template?: string): Promise<string | null> {
  mock.filters = filters;
  query = null;
  vi.spyOn(api, 'getDashboard').mockResolvedValue({
    id: 'd1', name: 'Latency', description: null, visibility: 'public', is_owner: true, owner_name: 'Analyst',
    created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
    layout: { columns: 12, rowHeight: 80, autoRun: false, items: [{ i: 'p1', x: 0, y: 0, w: 4, h: 3 }] },
    panels: [{
      id: 'p1', title: 'P', query: 'class_uid=4002 | stats count() by user.name', queryMode: 'piped',
      visualizationType: 'table', visualizationConfig: {}, timeRangeMode: 'dashboard', drilldownEnabled: true,
      drilldownTemplate: template,
    }],
  } as never);
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={['/dashboards/d1']}>
        <BreadcrumbProvider>
          <Routes>
            <Route path="/dashboards/:id" element={<DashboardView />} />
            <Route path="/search" element={<SearchPage />} />
          </Routes>
        </BreadcrumbProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByText('drill'));
  return query;
}

const expectWarning = () => {
  expect(mock.toast.warning).toHaveBeenCalledTimes(1);
  expect(mock.toast.warning.mock.calls[0][0]).toContain('“p95 latency”');
  expect(mock.toast.success).not.toHaveBeenCalled();
};
const expectNoNotice = () => {
  for (const kind of [mock.toast.warning, mock.toast.success, mock.toast.info]) expect(kind).not.toHaveBeenCalled();
};

beforeEach(() => {
  vi.stubGlobal('matchMedia', (media: string) => ({
    matches: false, media, addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {},
  }));
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('IntersectionObserver', class { observe() {} unobserve() {} disconnect() {} takeRecords() { return []; } });
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('no template: warns and stays when no clicked field can be searched', async () => {
  expect(await drill([BAD])).toBeNull();
  expectWarning();
});

it('no template: warns and keeps the filters that work', async () => {
  expect(await drill([GOOD, BAD])).toBe('class_uid=4002 user.name="alice"');
  expectWarning();
});

it('a template without $field opens with no notice', async () => {
  expect(await drill([BAD], 'actor.user.name=$value')).toBe('class_uid=4002 actor.user.name="10"');
  expectNoNotice();
});

it('a template with $field in the base search warns and stays', async () => {
  expect(await drill([BAD], '$field=$value | head 5')).toBeNull();
  expectWarning();
});

it('a template with $field only after a pipe opens with no notice', async () => {
  expect(await drill([BAD], 'class_uid=4002 | where $field=$value')).toContain('| where "p95 latency"="10"');
  expectNoNotice();
});

it('a template is not stopped by a later field it does not use', async () => {
  expect(await drill([GOOD, BAD], '$field=$value')).toBe('class_uid=4002 user.name="alice"');
  expectNoNotice();
});
