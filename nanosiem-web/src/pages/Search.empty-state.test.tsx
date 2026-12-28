// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// NAN-6153: before a search has run, the Search page replaces the empty
// TimelineVisualization / FieldsPanel / SearchResults panels with the frameless
// animated SearchEmptyState. Starting or completing a search mounts the normal
// workspace panels (including the post-search zero-results state).
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const net = vi.hoisted(() => ({
  search: vi.fn(),
  fieldStats: vi.fn(),
  stream: vi.fn(),
}));

vi.mock('@/hooks/use-api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/hooks/use-api')>();
  const idle = () => ({ mutate: vi.fn(async () => ({})), loading: false });
  return {
    ...actual,
    useSearch: () => ({ mutate: net.search, loading: false }),
    useFieldStats: () => ({ mutate: net.fieldStats, loading: false }),
    useSearchSql: idle,
    useExplainQuery: idle,
    useSearchFieldValues: idle,
    useCreateSavedSearch: idle,
    useDeleteSavedSearch: idle,
    useUpdateSavedSearch: idle,
    useShareSavedSearch: idle,
    useCreateSharedSearch: idle,
    useGetSharedSearch: idle,
    useStoreQueryExplanation: idle,
    useGetQueryExplanation: idle,
    useSavedSearches: () => ({ data: [], refetch: vi.fn() }),
    useSharedSearches: () => ({ data: [] }),
    useMelodStatus: () => ({ data: null }),
  };
});

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  const api = new Proxy({} as Record<string, unknown>, {
    get: (_t, prop) =>
      prop === 'searchStreamSSE'
        ? net.stream
        : vi.fn(async () => (String(prop).startsWith('list') ? [] : {})),
  });
  return { ...actual, api };
});

vi.mock('@/contexts/UserPreferencesContext', () => ({
  useUserPreferences: () => ({ defaultTimeRange: '7d', queryMode: 'piped' }),
}));
const auth = vi.hoisted(() => ({
  perms: new Set<string>(['search:view', 'search:execute', 'search:sql']),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1', email: 'a@b.c' },
    hasPermission: (p: string) => auth.perms.has(p),
    isAuthenticated: true,
  }),
}));
vi.mock('@/contexts/ScrollContainerContext', () => ({ useScrollContainer: () => null }));
vi.mock('@/contexts/PageContext', () => ({
  useHereCardOverride: () => {},
  usePageContext: () => ({ pageKey: 'search', hereCard: null, setHereCard: () => {} }),
}));
vi.mock('@/enterprise/contexts/NotebookContext', () => ({
  useNotebookCapture: () => ({
    captureSearch: vi.fn(),
    isActive: false,
    addEntityToNotebook: vi.fn(),
    addEntitiesToNotebook: vi.fn(),
  }),
}));
vi.mock('@/enterprise/hooks/use-melod-job', () => ({ useMelodJob: () => ({}) }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: { melod: false, edition: 'enterprise' } }),
}));
vi.mock('@/hooks/useSearchHistory', () => ({
  useSearchHistory: () => ({
    searchHistory: [],
    historyEnabled: false,
    toggleHistoryEnabled: vi.fn(),
    clearSearchHistory: vi.fn(),
    addToSearchHistory: vi.fn(),
    refreshHistory: vi.fn(),
  }),
}));
vi.mock('@/hooks/useSchemaFieldMap', () => ({ useSchemaFieldMap: () => null }));
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => false }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/components/DemoHints', () => ({
  SearchDemoHint: () => <div data-testid="demo-hint-stub" />,
}));
vi.mock('@/components/reports/ScheduleReportDialog', () => ({ ScheduleReportDialog: () => null }));
vi.mock('@/components/dashboard', () => ({ AddToDashboardDialog: () => null }));
vi.mock('@/components/search', () => ({
  FIELD_STATS_PINNED_COLUMNS: ['source_type'],
  TimelineVisualization: () => <div data-testid="timeline-panel-stub" />,
  FieldsPanel: () => <div data-testid="fields-panel-stub" />,
  SavedQueriesPalette: () => null,
  SearchJobsModal: () => null,
  DatasetSelector: () => null,
  SearchQueryInput: ({
    onQueryChange,
    onSearch,
  }: {
    onQueryChange: (q: string) => void;
    onSearch: (...a: unknown[]) => void;
  }) => (
    <>
      <button
        onClick={() => {
          const q = 'class_uid=3002';
          onQueryChange(q);
          onSearch(1, false, q);
        }}
      >
        Run query
      </button>
      <button onClick={() => onQueryChange('SELECT * FROM ocsf_logs')}>
        Type SQL
      </button>
    </>
  ),
  SearchResults: ({
    hasSearched,
    isSearching,
    results,
  }: {
    hasSearched: boolean;
    isSearching: boolean;
    results: unknown[];
  }) => (
    <div
      data-testid="results-panel-stub"
      data-has-searched={String(hasSearched)}
      data-is-searching={String(isSearching)}
      data-count={String(results.length)}
    />
  ),
}));

import { Search } from './Search';

function renderSearch() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/search']}>
        <Search />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(cleanup);

beforeEach(() => {
  auth.perms = new Set(['search:view', 'search:execute', 'search:sql']);
  net.search.mockReset();
  net.fieldStats.mockReset().mockResolvedValue({ fields: [] });
  net.stream.mockReset();
});

describe('Search pre-search empty state (NAN-6153)', () => {
  it('shows SearchEmptyState and omits empty Timeline, Fields, and Results panels before any search', () => {
    renderSearch();

    expect(screen.getByTestId('search-empty-state')).toBeTruthy();
    expect(screen.getByTestId('demo-hint-stub')).toBeTruthy();
    expect(screen.queryByTestId('timeline-panel-stub')).toBeNull();
    expect(screen.queryByTestId('fields-panel-stub')).toBeNull();
    expect(screen.queryByTestId('results-panel-stub')).toBeNull();
  });

  it('replaces SearchEmptyState with workspace panels as soon as a search starts and keeps them for 0-result runs', async () => {
    let finishStream: (() => void) | null = null;
    net.stream.mockImplementation((_req: unknown, cb: Record<string, (d: unknown) => void>) => {
      finishStream = () => {
        cb.onRows?.({ rows: [] });
        cb.onMetadata?.({
          total_count: 0,
          display_type: 'events',
          execution_time_ms: 8,
          histogram: [],
        });
        cb.onCompleted?.({ total_rows_delivered: 0 });
      };
      return { abort: vi.fn() };
    });

    renderSearch();
    expect(screen.getByTestId('search-empty-state')).toBeTruthy();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Run query' }));
    });

    // While searching: empty state is gone and workspace panels are visible.
    expect(screen.queryByTestId('search-empty-state')).toBeNull();
    expect(screen.getByTestId('timeline-panel-stub')).toBeTruthy();
    expect(screen.getByTestId('fields-panel-stub')).toBeTruthy();
    const resultsWhileSearching = screen.getByTestId('results-panel-stub');
    expect(resultsWhileSearching.dataset.isSearching).toBe('true');

    // After completing with 0 results: post-search SearchResults stays mounted.
    await act(async () => {
      finishStream?.();
    });
    await waitFor(() =>
      expect(screen.getByTestId('results-panel-stub').dataset.hasSearched).toBe('true'),
    );
    expect(screen.queryByTestId('search-empty-state')).toBeNull();
    expect(screen.getByTestId('results-panel-stub').dataset.count).toBe('0');
  });

  it('keeps SearchEmptyState when clicking Run with an empty query, and hides it on pre-search fatal errors', async () => {
    auth.perms = new Set(['search:view', 'search:execute']);
    renderSearch();

    // Empty-query click opens error drawer without flashing away the empty state.
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });
    expect(screen.getByTestId('search-error-drawer')).toBeTruthy();
    expect(screen.getByTestId('search-empty-state')).toBeTruthy();
    expect(screen.queryByTestId('results-panel-stub')).toBeNull();

    // Pre-search fatal error (e.g. SQL without search:sql permission) hides
    // SearchEmptyState without mounting empty panels.
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Type SQL' }));
    });
    await waitFor(() =>
      expect(screen.getByTestId('search-error-message').textContent).toContain('search:sql'),
    );
    expect(screen.queryByTestId('search-empty-state')).toBeNull();
    expect(screen.queryByTestId('timeline-panel-stub')).toBeNull();
    expect(screen.queryByTestId('results-panel-stub')).toBeNull();

    // Dismissing the fatal error restores SearchEmptyState cleanly.
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-error-dismiss'));
    });
    expect(screen.getByTestId('search-empty-state')).toBeTruthy();
  });
});
