// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
//
// NAN-6454: Centered-to-docked pre-search input bar transition on `/search`.
// Exercises the real Search page, SearchQueryInput, CodeMirror SearchQueryEditor,
// and decorative SearchEmptyState to verify single-element identity, FLIP motion,
// recent search chips, deep-link immediate docking, sticky latch, reset,
// interruption/veiling/AI cancellation, and prefers-reduced-motion compliance.

import { useState, useCallback } from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { EditorView } from '@codemirror/view';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { SearchHistoryEntry } from '@/hooks/useSearchHistory';
import {
  DOCK_DURATION_MS,
  DOCK_EASING,
  computeSearchStage,
  selectIdleRecentQueries,
} from '../search/useSearchDockTransition';

const mocks = vi.hoisted(() => ({
  stream: vi.fn(),
  async: vi.fn(),
  fields: vi.fn(),
  legacy: vi.fn(),
  sql: vi.fn(),
  cancel: vi.fn().mockResolvedValue({}),
  cancelJob: vi.fn().mockResolvedValue({}),
  getSearchJob: vi.fn().mockResolvedValue({ status: 'completed', result: { results: [], total_count: 0, fields: [], execution_time_ms: 1 } }),
  melodBuildQuery: vi.fn(),
  melodStart: vi.fn(),
  melodCancel: vi.fn(),
  melodReset: vi.fn(),
  melodConnected: false,
  noop: vi.fn(),
  mutation: vi.fn().mockResolvedValue({}),
  addHistory: vi.fn(),
  searchHistory: [] as SearchHistoryEntry[],
  savedSearches: [] as Array<{ id: string; name: string; query: string; query_mode: 'piped' | 'sql' }>,
  perms: new Set<string>(['search:view', 'search:execute', 'search:sql']),
}));

vi.mock('@/lib/api', () => ({
  ApiClientError: class extends Error {},
  api: {
    searchStreamSSE: mocks.stream,
    searchAsync: mocks.async,
    cancelSearch: mocks.cancel,
    cancelSearchJob: mocks.cancelJob,
    getSearchJob: mocks.getSearchJob,
    melodBuildQuery: mocks.melodBuildQuery,
    getExtFieldNames: async () => [],
    getSchemaFields: async () => ({ schema: 'ocsf', fields: [] }),
    listSearchJobs: async () => [],
  },
}));

vi.mock('@/hooks/use-api', async (importOriginal) => {
  const original = await importOriginal<typeof import('@/hooks/use-api')>();
  const hooks = Object.fromEntries(
    Object.keys(original)
      .filter((key) => key.startsWith('use'))
      .map((key) => [
        key,
        () => ({
          mutate: mocks.mutation,
          data: undefined,
          loading: false,
          refetch: mocks.noop,
        }),
      ]),
  );
  return {
    ...original,
    ...hooks,
    useSearch: () => ({ mutate: (...args: unknown[]) => mocks.legacy(...args) }),
    useSearchSql: () => ({ mutate: (...args: unknown[]) => mocks.sql(...args) }),
    useFieldStats: () => ({ mutate: mocks.fields }),
    useSavedSearches: () => ({ data: mocks.savedSearches, refetch: mocks.noop }),
    useSharedSearches: () => ({ data: [] }),
    useMelodStatus: () => ({ data: mocks.melodConnected ? { connected: true } : null }),
  };
});

vi.mock('@/hooks/use-capabilities', async (importOriginal) => ({
  ...(await importOriginal<object>()),
  useCapabilities: () => ({ capabilities: { melod: mocks.melodConnected, edition: 'enterprise' } }),
}));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1', email: 'analyst@nano.local' },
    hasPermission: (p: string) => mocks.perms.has(p),
    isAuthenticated: true,
  }),
}));
vi.mock('@/contexts/UserPreferencesContext', () => ({
  useUserPreferences: () => ({ defaultTimeRange: 'last_hour', queryMode: 'piped' }),
}));
vi.mock('@/contexts/ScrollContainerContext', () => ({ useScrollContainer: () => null }));
vi.mock('@/contexts/PageContext', () => ({
  useHereCardOverride: () => {},
  usePageContext: () => ({ pageKey: 'search', hereCard: null, setHereCard: () => {} }),
}));
vi.mock('@/enterprise/contexts/NotebookContext', () => ({
  useNotebookCapture: () => ({
    captureSearch: mocks.noop,
    isActive: false,
    addEntityToNotebook: mocks.noop,
    addEntitiesToNotebook: mocks.noop,
  }),
}));
vi.mock('@/enterprise/hooks/use-melod-job', () => ({
  useMelodJob: () => {
    const [loading, setLoading] = useState(false);
    const start = useCallback(async (fn: () => Promise<unknown>) => {
      setLoading(true);
      try {
        return await mocks.melodStart(fn);
      } finally {
        setLoading(false);
      }
    }, []);
    const cancel = useCallback(() => {
      mocks.melodCancel();
    }, []);
    const reset = useCallback(() => {
      mocks.melodReset();
      setLoading(false);
    }, []);
    return { start, cancel, reset, loading, result: null, error: null, progress: null };
  },
}));
vi.mock('@/hooks/useSearchHistory', () => ({
  useSearchHistory: () => ({
    searchHistory: mocks.searchHistory,
    historyEnabled: true,
    isLoading: false,
    toggleHistoryEnabled: mocks.noop,
    clearSearchHistory: mocks.noop,
    deleteHistoryEntry: mocks.noop,
    addToSearchHistory: mocks.addHistory,
    refreshHistory: mocks.noop,
  }),
}));
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => false }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/components/reports/ScheduleReportDialog', () => ({ ScheduleReportDialog: () => null }));
vi.mock('@/components/dashboard', () => ({ AddToDashboardDialog: () => null }));
vi.mock('@/components/DemoHints', () => ({
  SearchDemoHint: () => <div data-testid="demo-hint-stub" />,
}));

(globalThis as unknown as { ResizeObserver: unknown }).ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

import { Search } from '../Search';

function makeHistoryEntry(
  id: string,
  query: string,
  queryMode: 'piped' | 'sql' = 'piped',
): SearchHistoryEntry {
  return {
    id,
    query,
    queryMode,
    timeRange: { type: 'preset', preset: 'Last hour' },
    timestamp: new Date('2026-12-30T12:00:00Z'),
  };
}

function mockReducedMotion(reduce: boolean) {
  window.matchMedia = vi.fn().mockImplementation((query: string) => ({
    matches: query === '(prefers-reduced-motion: reduce)' ? reduce : query === '(min-width: 768px)',
    media: query,
    onchange: null,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    dispatchEvent: vi.fn(),
  }));
}

function renderSearch(entry = '/search') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[entry]}>
        <Search />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

async function getEditor(container: HTMLElement) {
  const content = await waitFor(() => {
    const el = container.querySelector('.cm-content') as HTMLElement | null;
    expect(el).toBeTruthy();
    return el!;
  });
  const view = EditorView.findFromDOM(content)!;
  expect(view).toBeTruthy();
  return { content, view };
}

function setEditorText(view: EditorView, text: string) {
  view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: text } });
}

function getPageRoot(container: HTMLElement): HTMLElement {
  const root = container.querySelector('.search-console-page') as HTMLElement | null;
  expect(root).toBeTruthy();
  return root!;
}

interface FakeAnimationHandle {
  onfinish: (() => void) | null;
  oncancel: (() => void) | null;
  cancel: ReturnType<typeof vi.fn>;
}

function setupFlipGeometry(page: HTMLElement, bar: HTMLElement, idleStage: HTMLElement) {
  vi.spyOn(page, 'getBoundingClientRect').mockReturnValue({
    top: 48, left: 64, right: 1424, bottom: 880, width: 1360, height: 832, x: 64, y: 48, toJSON: () => ({}),
  });
  vi.spyOn(idleStage, 'getBoundingClientRect').mockReturnValue({
    top: 356, left: 64, right: 1424, bottom: 660, width: 1360, height: 304, x: 64, y: 356, toJSON: () => ({}),
  });
  vi.spyOn(bar, 'getBoundingClientRect').mockImplementation(() =>
    page.dataset.searchStage === 'idle'
      ? { top: 240, left: 354, right: 1134, bottom: 336, width: 780, height: 96, x: 354, y: 240, toJSON: () => ({}) }
      : { top: 60, left: 64, right: 1424, bottom: 156, width: 1360, height: 96, x: 64, y: 60, toJSON: () => ({}) },
  );

  const anims: FakeAnimationHandle[] = [];
  const animateSpy = vi.fn().mockImplementation(() => {
    const handle: FakeAnimationHandle = {
      onfinish: null,
      oncancel: null,
      cancel: vi.fn(),
    };
    anims.push(handle);
    return handle;
  });
  (bar as unknown as { animate: typeof animateSpy }).animate = animateSpy;
  return { animateSpy, anims };
}

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  mocks.searchHistory = [];
  mocks.savedSearches = [];
  mocks.melodConnected = false;
  mocks.perms = new Set(['search:view', 'search:execute', 'search:sql']);
  mocks.fields.mockResolvedValue({ fields: [] });
  mocks.sql.mockResolvedValue({
    results: [],
    total_count: 0,
    fields: [],
    execution_time_ms: 4,
    display_type: 'table',
  });
  mocks.getSearchJob.mockResolvedValue({
    status: 'completed',
    result: { results: [], total_count: 0, fields: [], execution_time_ms: 1 },
  });
  mockReducedMotion(false);
});

afterEach(() => {
  vi.useRealTimers();
  cleanup();
});

describe('useSearchDockTransition helpers', () => {
  it('deduplicates, trims, skips blank entries, caps at 3, and respects allowSql', () => {
    const history: SearchHistoryEntry[] = [
      makeHistoryEntry('1', '   '),
      makeHistoryEntry('2', '  metadata.log_source=gcp_audit  '),
      makeHistoryEntry('3', 'metadata.log_source=gcp_audit'),
      makeHistoryEntry('4', 'SELECT count() FROM ocsf_logs', 'sql'),
      makeHistoryEntry('5', 'src_endpoint.ip="203.0.113.42"'),
      makeHistoryEntry('6', 'status_id=2'),
    ];
    expect(selectIdleRecentQueries(history, { allowSql: true }).map((e) => e.query)).toEqual([
      'metadata.log_source=gcp_audit',
      'SELECT count() FROM ocsf_logs',
      'src_endpoint.ip="203.0.113.42"',
    ]);
    expect(selectIdleRecentQueries(history, { allowSql: false }).map((e) => e.query)).toEqual([
      'metadata.log_source=gcp_audit',
      'src_endpoint.ip="203.0.113.42"',
      'status_id=2',
    ]);
  });

  it('computes idle, running, and results stages cleanly', () => {
    expect(
      computeSearchStage({
        docked: false,
        isSearching: false,
        aiLoading: false,
        hasAsyncJob: false,
        isDockTransitioning: false,
      }),
    ).toBe('idle');
    expect(
      computeSearchStage({
        docked: true,
        isSearching: true,
        aiLoading: false,
        hasAsyncJob: false,
        isDockTransitioning: false,
      }),
    ).toBe('running');
    expect(
      computeSearchStage({
        docked: true,
        isSearching: false,
        aiLoading: false,
        hasAsyncJob: false,
        isDockTransitioning: true,
      }),
    ).toBe('running');
    expect(
      computeSearchStage({
        docked: true,
        isSearching: false,
        aiLoading: false,
        hasAsyncJob: false,
        isDockTransitioning: false,
      }),
    ).toBe('results');
  });
});

describe('Search centered-to-docked transition (NAN-6454)', () => {
  it('opens in idle stage with one bar, focuses the editor, omits redundant heading, and renders up to 3 unique recent chips', async () => {
    mocks.searchHistory = [
      makeHistoryEntry('h1', 'metadata.log_source=gcp_audit'),
      makeHistoryEntry('h2', '  metadata.log_source=gcp_audit  '),
      makeHistoryEntry('h3', ''),
      makeHistoryEntry('h4', 'src_endpoint.ip="203.0.113.42"'),
      makeHistoryEntry('h5', 'status_id=2'),
      makeHistoryEntry('h6', 'class_uid=4003'),
    ];

    const { container } = renderSearch('/search');
    const page = getPageRoot(container);
    const { content } = await getEditor(container);

    expect(page.dataset.searchStage).toBe('idle');
    expect(screen.getAllByTestId('search-console-sticky')).toHaveLength(1);
    expect(content.contains(document.activeElement) || document.activeElement === content).toBe(true);
    expect(screen.getByTestId('demo-hint-stub')).toBeTruthy();

    // Decorative illustration is aria-hidden without redundant "No search yet" text
    const emptyState = screen.getByTestId('search-empty-state');
    expect(emptyState.getAttribute('aria-hidden')).toBe('true');
    expect(screen.queryByText(/No search yet/i)).toBeNull();

    // Up to 3 deduplicated recent search chips
    const chips = screen.getAllByTestId('search-idle-recent-chip');
    expect(chips.map((c) => c.textContent)).toEqual([
      'metadata.log_source=gcp_audit',
      'src_endpoint.ip="203.0.113.42"',
      'status_id=2',
    ]);

    // Existing footer controls remain intact (including Jobs & Saved queries)
    expect(screen.getByRole('button', { name: /Saved queries/i })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Jobs/i })).toBeTruthy();
    expect(screen.queryByTestId('search-new')).toBeNull();
  });

  it('omits the recent searches row completely when searchHistory has no non-empty queries', async () => {
    mocks.searchHistory = [makeHistoryEntry('h1', '   ')];

    const { container } = renderSearch('/search');
    await getEditor(container);

    expect(getPageRoot(container).dataset.searchStage).toBe('idle');
    expect(screen.queryByTestId('search-idle-recents')).toBeNull();
    expect(screen.getByTestId('search-empty-state')).toBeTruthy();
  });

  it('does not dock when typing single-line or multi-line queries in idle', async () => {
    const { container } = renderSearch('/search');
    const page = getPageRoot(container);
    const { view } = await getEditor(container);

    await act(async () => {
      setEditorText(view, 'class_uid=3002\n| stats count by user.name\n| sort -count');
    });

    expect(page.dataset.searchStage).toBe('idle');
    expect(screen.getByTestId('search-empty-state')).toBeTruthy();
    expect(mocks.stream).not.toHaveBeenCalled();
  });

  it('docks the exact same DOM bar/editor node with FLIP animation, fires API immediately, unmounts demo hint, and hides/inerts idle content', async () => {
    mocks.searchHistory = [makeHistoryEntry('h1', 'class_uid=3002')];

    let completeStream: (() => void) | null = null;
    mocks.stream.mockImplementation((_req: unknown, cb: Record<string, (d: unknown) => void>) => {
      completeStream = () => {
        cb.onRows?.({ rows: [{ timestamp: '2026-12-30T12:00:00Z', message: 'ok', metadata: { log_source: 'gcp_audit' } }] });
        cb.onMetadata?.({
          total_count: 1,
          display_type: 'events',
          execution_time_ms: 12,
          histogram: [],
        });
        cb.onCompleted?.({ total_rows_delivered: 1 });
      };
      return new AbortController();
    });

    const { container } = renderSearch('/search');
    const page = getPageRoot(container);
    const barBefore = screen.getByTestId('search-console-sticky');
    const { content: editorBefore, view } = await getEditor(container);
    const idleStage = screen.getByTestId('search-idle-stage');
    const { animateSpy, anims } = setupFlipGeometry(page, barBefore, idleStage);

    await act(async () => {
      setEditorText(view, 'metadata.log_source=gcp_audit');
    });
    expect(page.dataset.searchStage).toBe('idle');
    expect(screen.getByTestId('demo-hint-stub')).toBeTruthy();

    // Run search: request fires immediately, demo hint unmounts in the same commit,
    // focus stays in CodeMirror, and bar begins FLIP transition.
    const runBtn = screen.getByTestId('search-run');
    await act(async () => {
      fireEvent.mouseDown(runBtn);
      fireEvent.click(runBtn);
    });

    expect(mocks.stream).toHaveBeenCalledTimes(1);
    expect(page.dataset.searchStage).toBe('running');
    expect(page.dataset.dockTransitioning).toBe('true');
    expect(screen.queryByTestId('demo-hint-stub')).toBeNull();
    expect(editorBefore.contains(document.activeElement) || document.activeElement === editorBefore).toBe(true);

    // Single mounted bar & CodeMirror editor DOM node identity preserved.
    expect(screen.getByTestId('search-console-sticky')).toBe(barBefore);
    expect(container.querySelector('.cm-content')).toBe(editorBefore);

    // WAAPI FLIP called with compositor translate3d + smooth maxWidth (never scaleX!) and fill: 'none'.
    expect(animateSpy).toHaveBeenCalledTimes(1);
    const [keyframes, timing] = animateSpy.mock.calls[0] as [Array<Record<string, string>>, Record<string, unknown>];
    expect(keyframes[0].transform).toBe('translate3d(0px, 180px, 0)');
    expect(keyframes[0].maxWidth).toBe('780px');
    expect(keyframes[1].transform).toBe('translate3d(0, 0, 0)');
    expect(keyframes[1].maxWidth).toBe('1360px');
    expect(timing).toEqual({
      duration: DOCK_DURATION_MS,
      easing: DOCK_EASING,
      fill: 'none',
    });

    // Live idle stage is gone; exiting overlay is aria-hidden + inert.
    expect(screen.queryByTestId('search-empty-state')).toBeNull();
    expect(screen.queryByTestId('search-idle-recent-chip')).toBeNull();
    const exiting = screen.getByTestId('search-idle-stage-exiting');
    expect(exiting.getAttribute('aria-hidden')).toBe('true');
    expect(exiting.hasAttribute('inert')).toBe(true);

    // If results arrive before the 460ms glide completes, hold reveal until glide finishes.
    await act(async () => {
      completeStream?.();
    });
    expect(page.dataset.searchStage).toBe('running');
    expect(container.querySelector('.search-workspace-shell--waiting')).toBeTruthy();

    // Once the FLIP animation completes: stage flips to results, exiting overlay
    // unmounts, results animate in, and no lingering transform remains on the sticky bar.
    await act(async () => {
      anims[0].onfinish?.();
    });
    expect(page.dataset.searchStage).toBe('results');
    expect(page.dataset.dockTransitioning).toBeUndefined();
    expect(screen.queryByTestId('search-idle-stage-exiting')).toBeNull();
    expect(container.querySelector('.search-workspace-shell--waiting')).toBeNull();
    expect(container.querySelector('.search-workspace-shell--entering')).toBeTruthy();
    expect(barBefore.style.transform).toBe('');
    expect(barBefore.style.maxWidth).toBe('');
  });

  it('keeps stage running and reveals the loading workspace once FLIP finishes on slow searches (> 460ms)', async () => {
    let completeStream: (() => void) | null = null;
    mocks.stream.mockImplementation((_req: unknown, cb: Record<string, (d: unknown) => void>) => {
      completeStream = () => {
        cb.onRows?.({ rows: [] });
        cb.onMetadata?.({ total_count: 0, display_type: 'events', execution_time_ms: 820, histogram: [] });
        cb.onCompleted?.({ total_rows_delivered: 0 });
      };
      return new AbortController();
    });

    const { container } = renderSearch('/search');
    const page = getPageRoot(container);
    const bar = screen.getByTestId('search-console-sticky');
    const { view } = await getEditor(container);
    const idleStage = screen.getByTestId('search-idle-stage');
    const { anims } = setupFlipGeometry(page, bar, idleStage);

    await act(async () => {
      setEditorText(view, 'class_uid=3002');
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });

    expect(page.dataset.searchStage).toBe('running');
    expect(container.querySelector('.search-workspace-shell--waiting')).toBeTruthy();

    // FLIP completes while search is still in-flight (> 460ms): stage stays 'running'
    // and workspace unveils to show the loading indicator.
    await act(async () => {
      anims[0].onfinish?.();
    });
    expect(page.dataset.searchStage).toBe('running');
    expect(page.dataset.dockTransitioning).toBeUndefined();
    expect(container.querySelector('.search-workspace-shell--waiting')).toBeNull();
    expect(container.querySelector('.search-workspace-shell--entering')).toBeTruthy();

    // Stream completes later -> transitions to 'results'.
    await act(async () => {
      completeStream?.();
    });
    expect(page.dataset.searchStage).toBe('results');
  });

  it('handles rapid interruption (Run -> New search -> Run within 460ms) cleanly by cancelling prior animation', async () => {
    mocks.stream.mockImplementation(() => new AbortController());

    const { container } = renderSearch('/search');
    const page = getPageRoot(container);
    const bar = screen.getByTestId('search-console-sticky');
    const { view } = await getEditor(container);
    const idleStage = screen.getByTestId('search-idle-stage');
    const { animateSpy, anims } = setupFlipGeometry(page, bar, idleStage);

    // First Run starts FLIP #1.
    await act(async () => {
      setEditorText(view, 'status_id=2');
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });
    expect(animateSpy).toHaveBeenCalledTimes(1);
    expect(page.dataset.dockTransitioning).toBe('true');

    // Immediately interrupt with New search before 460ms finishes.
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-new'));
    });
    expect(anims[0].cancel).toHaveBeenCalledTimes(1);
    expect(page.dataset.searchStage).toBe('idle');
    expect(page.dataset.dockTransitioning).toBeUndefined();
    expect(screen.queryByTestId('search-idle-stage-exiting')).toBeNull();
    expect(bar.style.transform).toBe('');
    expect(bar.style.maxWidth).toBe('');

    // Re-mock geometry on the freshly mounted idle stage, then Run again.
    const nextIdleStage = screen.getByTestId('search-idle-stage');
    vi.spyOn(nextIdleStage, 'getBoundingClientRect').mockReturnValue({
      top: 356, left: 64, right: 1424, bottom: 660, width: 1360, height: 304, x: 64, y: 356, toJSON: () => ({}),
    });

    await act(async () => {
      setEditorText(view, 'class_uid=4003');
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });
    expect(animateSpy).toHaveBeenCalledTimes(2);
    expect(page.dataset.searchStage).toBe('running');
    expect(page.dataset.dockTransitioning).toBe('true');

    await act(async () => {
      anims[1].onfinish?.();
    });
    expect(page.dataset.dockTransitioning).toBeUndefined();
  });

  it('clicking a recent search chip populates query, retains editor focus, clears AI suggestion, and respects canSql', async () => {
    // 1. Without search:sql, SQL history entries are excluded from idle chips.
    mocks.perms = new Set(['search:view', 'search:execute']);
    mocks.searchHistory = [
      makeHistoryEntry('h1', 'SELECT count() FROM ocsf_logs', 'sql'),
      makeHistoryEntry('h2', 'status_id=2', 'piped'),
    ];
    mocks.stream.mockImplementation(() => new AbortController());

    const view1 = renderSearch('/search');
    await getEditor(view1.container);
    expect(screen.getAllByTestId('search-idle-recent-chip').map((c) => c.textContent)).toEqual([
      'status_id=2',
    ]);
    cleanup();

    // 2. With search:sql + connected meloD, SQL chips appear and run in SQL mode,
    // and clicking a chip after NL prose immediately clears AI mode.
    mocks.perms = new Set(['search:view', 'search:execute', 'search:sql']);
    mocks.melodConnected = true;
    const { container } = renderSearch('/search');
    const page = getPageRoot(container);
    const { content, view } = await getEditor(container);

    // Type NL text so the AI suggestion pill activates after debounce.
    await act(async () => {
      setEditorText(view, 'show me failed logins from yesterday');
    });
    await waitFor(() => {
      expect(container.querySelector('[data-ai-mode="true"]')).toBeTruthy();
    });

    const chips = screen.getAllByTestId('search-idle-recent-chip');
    expect(chips.map((c) => c.textContent)).toEqual([
      'SELECT count() FROM ocsf_logs',
      'status_id=2',
    ]);

    await act(async () => {
      fireEvent.click(chips[0]);
    });

    expect(view.state.doc.toString()).toBe('SELECT count() FROM ocsf_logs');
    expect(container.querySelector('[data-ai-mode="true"]')).toBeNull();
    expect(mocks.sql).toHaveBeenCalledTimes(1);
    expect(content.contains(document.activeElement) || document.activeElement === content).toBe(true);
    expect(page.dataset.searchStage).not.toBe('idle');
  });

  it('deep-linked URLs (#q=, ?q=, #s=, #saved=, #job_id=, #ai=true) start docked immediately with zero motion', async () => {
    mocks.stream.mockImplementation(() => new AbortController());
    mocks.mutation.mockResolvedValue({
      query: 'class_uid=3002',
      query_mode: 'piped',
      time_range_preset: 'Last hour',
    });
    mocks.savedSearches = [
      { id: 'sv-1', name: 'Auth failures', query: 'class_uid=3002 status_id=2', query_mode: 'piped' },
    ];

    const urls = [
      '/search#q=status_id%3D2',
      '/search?q=status_id%3D2',
      '/search#s=abc123',
      '/search#saved=sv-1',
      '/search#job_id=job-42',
      '/search#ai=true',
    ];
    for (const url of urls) {
      cleanup();
      const { container } = renderSearch(url);
      const page = getPageRoot(container);
      expect(page.dataset.searchStage, url).not.toBe('idle');
      expect(page.dataset.dockTransitioning, url).toBeUndefined();
      expect(screen.queryByTestId('search-idle-stage')).toBeNull();
      expect(screen.queryByTestId('search-idle-stage-exiting')).toBeNull();
      expect(screen.queryByTestId('demo-hint-stub')).toBeNull();
    }
  });

  it('stays docked once docked when clearing input, receiving 0 results, or encountering errors', async () => {
    let completeWithZero: (() => void) | null = null;
    mocks.stream
      .mockImplementationOnce((_req: unknown, cb: Record<string, (d: unknown) => void>) => {
        completeWithZero = () => {
          cb.onRows?.({ rows: [] });
          cb.onMetadata?.({ total_count: 0, display_type: 'events', execution_time_ms: 4, histogram: [] });
          cb.onCompleted?.({ total_rows_delivered: 0 });
        };
        return new AbortController();
      })
      .mockImplementationOnce((_req: unknown, cb: Record<string, (d: unknown) => void>) => {
        cb.onError?.({ code: 'PARSE_ERROR', message: 'Parse error near |' });
        return new AbortController();
      });

    const { container } = renderSearch('/search');
    const page = getPageRoot(container);
    const { view } = await getEditor(container);

    await act(async () => {
      setEditorText(view, 'class_uid=9999');
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });
    await act(async () => {
      completeWithZero?.();
    });
    expect(page.dataset.searchStage).toBe('results');

    // Clearing the query MUST NOT bounce back to idle.
    await act(async () => {
      setEditorText(view, '');
    });
    expect(page.dataset.searchStage).toBe('results');
    expect(screen.queryByTestId('search-idle-stage')).toBeNull();

    // A parse error MUST NOT bounce back to idle or restore demo hint.
    await act(async () => {
      setEditorText(view, 'class_uid=3002 |');
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });
    await waitFor(() => expect(screen.getByTestId('search-error-drawer')).toBeTruthy());
    expect(page.dataset.searchStage).toBe('results');
    expect(screen.queryByTestId('search-idle-stage')).toBeNull();
    expect(screen.queryByTestId('demo-hint-stub')).toBeNull();
  });

  it('veils the error drawer during dock FLIP and reveals it once the bar lands', async () => {
    mocks.stream.mockImplementation((_req: unknown, cb: Record<string, (d: unknown) => void>) => {
      cb.onError?.({ code: 'PARSE_ERROR', message: 'Parse error near badcmd' });
      return new AbortController();
    });

    const { container } = renderSearch('/search');
    const page = getPageRoot(container);
    const bar = screen.getByTestId('search-console-sticky');
    const { view } = await getEditor(container);
    const idleStage = screen.getByTestId('search-idle-stage');
    const { anims } = setupFlipGeometry(page, bar, idleStage);

    await act(async () => {
      setEditorText(view, 'badcmd |');
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });

    // While FLIP is still running, the error drawer is veiled (not exposed yet).
    expect(page.dataset.dockTransitioning).toBe('true');
    expect(screen.queryByTestId('search-error-drawer')).toBeNull();

    // Once the bar finishes landing, the error drawer slides open.
    await act(async () => {
      anims[0].onfinish?.();
    });
    expect(page.dataset.dockTransitioning).toBeUndefined();
    expect(screen.getByTestId('search-error-drawer')).toBeTruthy();
  });

  it('veils the AI panel during dock FLIP and cancels in-flight buildQueryJob on New search without letting stale completion re-dock idle', async () => {
    mocks.melodConnected = true;
    let resolveAi: ((val: unknown) => void) | null = null;
    mocks.melodStart.mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveAi = resolve;
        }),
    );

    const { container } = renderSearch('/search');
    const page = getPageRoot(container);
    const bar = screen.getByTestId('search-console-sticky');
    const { view } = await getEditor(container);
    const idleStage = screen.getByTestId('search-idle-stage');
    const { anims } = setupFlipGeometry(page, bar, idleStage);

    // Type NL prose so AI suggestion activates.
    await act(async () => {
      setEditorText(view, 'show me failed logins from yesterday');
    });
    await waitFor(() => {
      expect(container.querySelector('[data-ai-mode="true"]')).toBeTruthy();
    });

    // Trigger AI run via Run button.
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });

    expect(page.dataset.searchStage).toBe('running');
    expect(page.dataset.dockTransitioning).toBe('true');
    const aiPanel = screen.getByTestId('search-ai-panel');
    expect(aiPanel.className).toContain('search-workspace-shell--waiting');

    // Finish dock move -> AI panel unveils cleanly while still analyzing.
    await act(async () => {
      anims[0].onfinish?.();
    });
    expect(screen.getByTestId('search-ai-panel').className).not.toContain('search-workspace-shell--waiting');

    // Click New search while buildQueryJob is still pending.
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-new'));
    });
    expect(mocks.melodCancel).toHaveBeenCalledTimes(1);
    expect(mocks.melodReset).toHaveBeenCalledTimes(1);
    expect(page.dataset.searchStage).toBe('idle');
    expect(screen.queryByTestId('search-ai-panel')).toBeNull();

    // Late resolution of the cancelled AI job MUST NOT overwrite query, open AI panel, or re-dock.
    await act(async () => {
      resolveAi?.({
        query: {
          npl_query: 'class_uid=3002 status_id=2',
          explanation: 'Stale AI answer',
        },
      });
      await new Promise((r) => setTimeout(r, 150));
    });
    expect(page.dataset.searchStage).toBe('idle');
    expect(view.state.doc.toString()).toBe('');
    expect(screen.queryByTestId('search-ai-panel')).toBeNull();
    expect(mocks.stream).not.toHaveBeenCalled();
  });

  it('resetting via New search returns to idle, clears query/errors, keeps the same bar node, and focuses the editor', async () => {
    mocks.stream.mockImplementation((_req: unknown, cb: Record<string, (d: unknown) => void>) => {
      cb.onError?.({ code: 'PARSE_ERROR', message: 'Parse error near badcmd' });
      return new AbortController();
    });

    const { container } = renderSearch('/search');
    const page = getPageRoot(container);
    const barNode = screen.getByTestId('search-console-sticky');
    const { content, view } = await getEditor(container);

    await act(async () => {
      setEditorText(view, 'badcmd |');
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });
    await waitFor(() => expect(screen.getByTestId('search-error-drawer')).toBeTruthy());
    expect(page.dataset.searchStage).toBe('results');

    // Click New search to reset back to idle.
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-new'));
    });

    expect(page.dataset.searchStage).toBe('idle');
    expect(view.state.doc.toString()).toBe('');
    expect(screen.queryByTestId('search-error-drawer')).toBeNull();
    expect(screen.getByTestId('search-empty-state')).toBeTruthy();
    expect(screen.getByTestId('search-console-sticky')).toBe(barNode);
    expect(content.contains(document.activeElement) || document.activeElement === content).toBe(true);
    // Regression guard: resetting from a URL-recorded search must never echo
    // back into a re-run of the previous query.
    expect(mocks.stream).toHaveBeenCalledTimes(1);
  });

  it('completes dock transition via failsafe timer and cancels active WAAPI animation on unmount', async () => {
    mocks.stream.mockImplementation((_req: unknown, cb: Record<string, (d: unknown) => void>) => {
      cb.onRows?.({ rows: [] });
      cb.onMetadata?.({ total_count: 0, display_type: 'events', execution_time_ms: 4, histogram: [] });
      cb.onCompleted?.({ total_rows_delivered: 0 });
      return new AbortController();
    });

    // Part 1: failsafe timer completes dock if onfinish never fires.
    vi.useFakeTimers();
    const first = renderSearch('/search');
    const page1 = getPageRoot(first.container);
    const bar1 = screen.getByTestId('search-console-sticky');
    const content1 = first.container.querySelector('.cm-content') as HTMLElement;
    const view1 = EditorView.findFromDOM(content1)!;
    const idle1 = screen.getByTestId('search-idle-stage');
    setupFlipGeometry(page1, bar1, idle1);

    await act(async () => {
      setEditorText(view1, 'status_id=2');
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });
    expect(page1.dataset.dockTransitioning).toBe('true');

    await act(async () => {
      vi.advanceTimersByTime(DOCK_DURATION_MS + 70);
    });
    expect(page1.dataset.dockTransitioning).toBeUndefined();
    expect(page1.dataset.searchStage).toBe('results');
    vi.useRealTimers();
    first.unmount();

    // Part 2: unmounting mid-transition cancels the WAAPI animation cleanly.
    const second = renderSearch('/search');
    const page2 = getPageRoot(second.container);
    const bar2 = screen.getByTestId('search-console-sticky');
    const { view: view2 } = await getEditor(second.container);
    const idle2 = screen.getByTestId('search-idle-stage');
    const { anims } = setupFlipGeometry(page2, bar2, idle2);

    await act(async () => {
      setEditorText(view2, 'status_id=2');
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });
    expect(anims[0].cancel).not.toHaveBeenCalled();

    second.unmount();
    expect(anims[0].cancel).toHaveBeenCalledTimes(1);
  });

  it('finishes CSS-transition fallback on transitionend for max-width as well as transform', async () => {
    mocks.stream.mockImplementation((_req: unknown, cb: Record<string, (d: unknown) => void>) => {
      cb.onRows?.({ rows: [] });
      cb.onMetadata?.({ total_count: 0, display_type: 'events', execution_time_ms: 4, histogram: [] });
      cb.onCompleted?.({ total_rows_delivered: 0 });
      return new AbortController();
    });

    const { container } = renderSearch('/search');
    const page = getPageRoot(container);
    const bar = screen.getByTestId('search-console-sticky');
    const { view } = await getEditor(container);
    const idleStage = screen.getByTestId('search-idle-stage');
    setupFlipGeometry(page, bar, idleStage);
    // Remove WAAPI animate so the CSS-transition fallback runs.
    (bar as unknown as { animate?: unknown }).animate = undefined;

    await act(async () => {
      setEditorText(view, 'status_id=2');
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });
    expect(page.dataset.dockTransitioning).toBe('true');

    // Dispatch transitionend for max-width (when deltaY === 0 on short viewports).
    const evt = new Event('transitionend', { bubbles: true });
    Object.defineProperty(evt, 'propertyName', { value: 'max-width' });
    await act(async () => {
      bar.dispatchEvent(evt);
    });

    expect(page.dataset.dockTransitioning).toBeUndefined();
    expect(page.dataset.searchStage).toBe('results');
    expect(bar.style.transition).toBe('');
    expect(bar.style.transform).toBe('');
    expect(bar.style.maxWidth).toBe('');
  });

  it('skips FLIP animation and exiting overlay under prefers-reduced-motion: reduce', async () => {
    mockReducedMotion(true);
    mocks.stream.mockImplementation((_req: unknown, cb: Record<string, (d: unknown) => void>) => {
      cb.onRows?.({ rows: [] });
      cb.onMetadata?.({ total_count: 0, display_type: 'events', execution_time_ms: 5, histogram: [] });
      cb.onCompleted?.({ total_rows_delivered: 0 });
      return new AbortController();
    });

    const { container } = renderSearch('/search');
    const page = getPageRoot(container);
    const bar = screen.getByTestId('search-console-sticky');
    const { view } = await getEditor(container);
    const idleStage = screen.getByTestId('search-idle-stage');
    const { animateSpy } = setupFlipGeometry(page, bar, idleStage);

    await act(async () => {
      setEditorText(view, 'status_id=2');
    });
    await act(async () => {
      fireEvent.click(screen.getByTestId('search-run'));
    });

    expect(animateSpy).not.toHaveBeenCalled();
    expect(page.dataset.dockTransitioning).toBeUndefined();
    expect(page.dataset.searchStage).toBe('results');
    expect(screen.queryByTestId('search-idle-stage-exiting')).toBeNull();
  });
});
