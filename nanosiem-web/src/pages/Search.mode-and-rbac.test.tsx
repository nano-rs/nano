// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { Search, parseQueryMode } from './Search';
import { grantSearchAutoRun } from '@/lib/search-auto-run';

const mocks = vi.hoisted(() => ({
  perms: new Set<string>(),
  stream: vi.fn(),
  async: vi.fn(),
  fields: vi.fn(),
  legacy: vi.fn(),
  cancel: vi.fn().mockResolvedValue({}),
  cancelJob: vi.fn().mockResolvedValue({}),
  noop: vi.fn(),
  mutation: vi.fn().mockResolvedValue({}),
  history: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  ApiClientError: class extends Error {},
  api: {
    searchStreamSSE: mocks.stream,
    searchAsync: mocks.async,
    cancelSearch: mocks.cancel,
    cancelSearchJob: mocks.cancelJob,
    getExtFieldNames: async () => [],
    getSchemaFields: async () => ({ schema: 'ocsf', fields: [] }),
    listSearchJobs: async () => [],
    search: async () => ({ results: [], total_count: 0, fields: [] }),
  },
}));
vi.mock('@/hooks/use-api', async (importOriginal) => {
  const original = await importOriginal<typeof import('@/hooks/use-api')>();
  const hooks = Object.fromEntries(
    Object.keys(original)
      .filter((key) => key.startsWith('use'))
      .map((key) => [
        key,
        () => ({ mutate: mocks.mutation, data: undefined, loading: false, refetch: mocks.noop }),
      ]),
  );
  return {
    ...original,
    ...hooks,
    useSearch: () => ({ mutate: (...args: unknown[]) => mocks.legacy(...args) }),
    useFieldStats: () => ({ mutate: mocks.fields }),
  };
});
vi.mock('@/hooks/use-capabilities', async (importOriginal) => ({
  ...(await importOriginal<object>()),
  useCapabilities: () => ({ capabilities: {} }),
}));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: {},
    hasPermission: (p: string) => mocks.perms.has(p),
    isAuthenticated: true,
  }),
}));
vi.mock('@/contexts/UserPreferencesContext', () => ({
  useUserPreferences: () => ({ defaultTimeRange: '1h', queryMode: 'piped' }),
}));
vi.mock('@/contexts/PageContext', () => ({
  useHereCardOverride: () => {},
  usePageContext: () => ({ pageKey: 'search', hereCard: null, setHereCard: () => {} }),
}));
vi.mock('@/enterprise/contexts/NotebookContext', () => ({
  useNotebookCapture: () => ({ captureSearch: mocks.noop }),
}));
vi.mock('@/enterprise/hooks/use-melod-job', () => ({
  useMelodJob: () => ({ loading: false }),
}));
vi.mock('@/hooks/useSearchHistory', () => ({
  useSearchHistory: () => ({ searchHistory: [], addToSearchHistory: mocks.history, refreshHistory: mocks.noop }),
}));
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => false }));
vi.mock('@/components/reports/ScheduleReportDialog', () => ({ ScheduleReportDialog: () => null }));
vi.mock('@/components/dashboard', () => ({ AddToDashboardDialog: () => null }));
vi.mock('@/components/DemoHints', () => ({ SearchDemoHint: () => null }));
(globalThis as unknown as { ResizeObserver: unknown }).ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  mocks.perms = new Set<string>();
  mocks.fields.mockResolvedValue({ fields: [] });
  mocks.stream.mockImplementation((_request, callbacks) => {
    queueMicrotask(() => callbacks.onError?.({ code: 'NETWORK_ERROR', message: 'no sse' }));
    return new AbortController();
  });
  mocks.async.mockImplementation(async () => ({
    results: [{ 'metadata.log_source': 'aws_cloudtrail', count: 3 }],
    total_count: 1,
    fields: [],
    execution_time_ms: 1,
    display_type: 'table',
  }));
});
afterEach(cleanup);

function mountSearch(entry: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[entry]}>
        <Search />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('parseQueryMode', () => {
  it('accepts sql and normalizes all other values (npl, baseline_scan, natural, null) to piped', () => {
    expect(parseQueryMode('sql')).toBe('sql');
    expect(parseQueryMode('piped')).toBe('piped');
    expect(parseQueryMode('npl')).toBe('piped');
    expect(parseQueryMode('baseline_scan')).toBe('piped');
    expect(parseQueryMode('natural')).toBe('piped');
    expect(parseQueryMode(null)).toBe('piped');
    expect(parseQueryMode(undefined)).toBe('piped');
    expect(parseQueryMode('bogus')).toBe('piped');
  });
});

describe('Search toolbar RBAC gates & URL mode normalization', () => {
  it('hides Promote to Rule, Pin to Dashboard, and Schedule report when permissions are absent', async () => {
    mocks.perms = new Set(['search:view']);
    const q = 'class_uid=3002';
    mountSearch(`/search#q=${encodeURIComponent(q)}&mode=npl&run=${grantSearchAutoRun(q)}`);

    await waitFor(() => expect(mocks.stream).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole('button', { name: 'Promote to Rule' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Pin to Dashboard' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Schedule report' })).toBeNull();
  }, 20_000);

  it('renders Promote to Rule even when arriving via legacy mode=npl, once permissions are granted', async () => {
    mocks.perms = new Set([
      'search:view',
      'search:execute',
      'detections:create',
      'dashboards:create',
    ]);
    const q = 'class_uid=3002';
    mountSearch(`/search#q=${encodeURIComponent(q)}&mode=npl&run=${grantSearchAutoRun(q)}`);

    await waitFor(() => expect(mocks.async).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Promote to Rule' })).toBeTruthy());
    expect(screen.getByRole('button', { name: 'Pin to Dashboard' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Schedule report' })).toBeTruthy();
  }, 20_000);
});
