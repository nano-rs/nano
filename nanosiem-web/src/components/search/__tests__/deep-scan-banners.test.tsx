// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type {
  AssetDossierResponse,
  CloudDossierResponse,
  CloudOverviewResponse,
  QueryWarning,
  RetroResponse,
  SearchJobStatus,
  SearchResponse,
  TimeRange,
} from '@/lib/api/types';
import { TooltipProvider } from '@/components/ui/tooltip';

const apiMocks = vi.hoisted(() => ({
  searchAsync: vi.fn(),
  getSearchJob: vi.fn(),
  cancelSearchJob: vi.fn(),
  getRetro: vi.fn(),
  getCloudOverview: vi.fn(),
  getCloudDossier: vi.fn(),
  getAssetDossier: vi.fn(),
  getAssetEvents: vi.fn(),
  getEntityContext: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  api: {
    searchAsync: apiMocks.searchAsync,
    getSearchJob: apiMocks.getSearchJob,
    cancelSearchJob: apiMocks.cancelSearchJob,
    getRetro: apiMocks.getRetro,
    getCloudOverview: apiMocks.getCloudOverview,
    getCloudDossier: apiMocks.getCloudDossier,
    getAssetDossier: apiMocks.getAssetDossier,
    getAssetEvents: apiMocks.getAssetEvents,
    getEntityContext: apiMocks.getEntityContext,
  },
}));

vi.mock('@/hooks/useSchemaFieldMap', () => ({
  useSchemaFieldMap: () => ({
    ready: true,
    isOcsf: true,
    profile: 'ocsf',
    field: (k: string) => k,
    candidates: (k: string) => [k],
    columnsOf: () => ['device.hostname'],
    guard: (fn: () => void) => fn,
  }),
  useIsOcsfOptional: () => true,
  useKnownSchemaFieldsOptional: () => undefined,
}));

vi.mock('react-router-dom', () => ({
  useNavigate: () => vi.fn(),
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    capabilities: { behavior: false, melod: false },
    isEnterprise: false,
    loading: false,
  }),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u-1', username: 'analyst', permissions: [] },
    hasPermission: () => false,
  }),
}));

vi.mock('../asset/AssetPrevalenceCard', () => ({
  AssetPrevalenceCard: () => null,
}));

vi.mock('../asset/AssetBaselineCard', () => ({
  AssetBaselineCard: () => null,
}));

import {
  buildDeepScanScopeKey,
  extractViewTruncationWarnings,
  formatDeepScanProgress,
  isInteractiveDeepScanDisplayType,
  type DeepScanController,
  type DeepScanViewKind,
} from '../deep-scan';
import { useDeepScanJob } from '../useDeepScanJob';
import { InteractiveViewTruncationBanner } from '../InteractiveTruncationBanner';
import { RetroTruncationBanner } from '../retro/RetroTruncationBanner';
import { RetroView } from '../retro/RetroView';
import { clearRetroPageCache } from '../retro/useRetro';
import { BaselineView } from '../baseline/BaselineView';
import { LateralView } from '../lateral';
import { CloudOverviewView } from '../cloud-overview';
import { CloudPrincipalDossier } from '../cloud-dossier';
import { AssetView } from '../asset';

const TIME_RANGE: TimeRange = {
  start: '2026-12-01T00:00:00Z',
  end: '2026-12-14T00:00:00Z',
};

function makeController(over: Partial<DeepScanController> = {}): DeepScanController {
  return {
    status: 'idle',
    jobId: null,
    progress: null,
    queuePosition: null,
    error: null,
    completedForCurrentScope: false,
    canRun: true,
    start: vi.fn(),
    cancel: vi.fn(),
    openJobs: vi.fn(),
    ...over,
  };
}

function makeWarning(code: string, message = 'Hit interactive scan cap'): QueryWarning {
  return {
    severity: 'warning',
    code,
    message,
    suggestion: 'Narrow the time range',
    impact: 'Results may be partial',
  };
}

function deferred<T>() {
  let resolve!: (val: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** Test harness for `useDeepScanJob` + `InteractiveViewTruncationBanner`. */
function DeepScanHarness({
  view = 'baseline',
  query,
  timeRange,
  warnings,
  runRevision = 0,
  resultDeepScanned = false,
  onComplete,
  onOpenJobs,
}: {
  view?: DeepScanViewKind;
  query: string;
  timeRange: TimeRange;
  warnings: QueryWarning[];
  runRevision?: number;
  resultDeepScanned?: boolean;
  onComplete: (result: SearchResponse, status: SearchJobStatus) => void;
  onOpenJobs?: () => void;
}) {
  const deepScan = useDeepScanJob({
    query,
    timeRange,
    dataset: 'logs',
    runRevision,
    resultDeepScanned,
    onComplete,
    onOpenJobs,
    pollIntervalMs: 10,
  });

  return (
    <InteractiveViewTruncationBanner
      view={view}
      warnings={warnings}
      deepScan={deepScan}
      deepScanned={resultDeepScanned}
    />
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  clearRetroPageCache();
});

afterEach(() => {
  cleanup();
});

describe('deep-scan pure helpers', () => {
  it('recognizes all 5 interactive deep-scan display types and rejects others', () => {
    for (const dt of ['asset', 'baseline', 'lateral', 'retro', 'cloud'] as const) {
      expect(isInteractiveDeepScanDisplayType(dt)).toBe(true);
    }
    expect(isInteractiveDeepScanDisplayType('events')).toBe(false);
    expect(isInteractiveDeepScanDisplayType('table')).toBe(false);
    expect(isInteractiveDeepScanDisplayType('tree')).toBe(false);
    expect(isInteractiveDeepScanDisplayType(undefined)).toBe(false);
  });

  it('filters warnings strictly to each view and ignores unrelated codes', () => {
    const warnings = [
      makeWarning('ASSET_VIEW_SCAN_TRUNCATED'),
      makeWarning('BASELINE_SCAN_TRUNCATED'),
      makeWarning('OCSF_EXT_REMAPPED'),
    ];
    expect(extractViewTruncationWarnings('asset', warnings).map((w) => w.code)).toEqual([
      'ASSET_VIEW_SCAN_TRUNCATED',
    ]);
    expect(extractViewTruncationWarnings('baseline', warnings).map((w) => w.code)).toEqual([
      'BASELINE_SCAN_TRUNCATED',
    ]);
    expect(extractViewTruncationWarnings('cloud', warnings)).toEqual([]);
  });

  it('builds distinct scope keys when query, window, or dataset changes', () => {
    const base = buildDeepScanScopeKey('device.hostname="web-1" | asset', TIME_RANGE, 'logs');
    expect(buildDeepScanScopeKey('device.hostname="web-2" | asset', TIME_RANGE, 'logs')).not.toBe(base);
    expect(
      buildDeepScanScopeKey(
        'device.hostname="web-1" | asset',
        { start: '2026-12-02T00:00:00Z', end: TIME_RANGE.end },
        'logs',
      ),
    ).not.toBe(base);
    expect(buildDeepScanScopeKey('device.hostname="web-1" | asset', TIME_RANGE, 'signals')).not.toBe(base);
  });

  it('formats compact mono progress text cleanly across states', () => {
    expect(formatDeepScanProgress('submitting', null, null)).toContain('Submitting');
    expect(formatDeepScanProgress('queued', null, 3)).toBe('Queued (#3)…');
    expect(
      formatDeepScanProgress(
        'running',
        { rows_scanned: 12000, rows_total: 24000, percent: 50, elapsed_ms: 2400 },
        null,
      ),
    ).toBe('Running full scan · 50% · 2.4s…');
  });
});

describe('InteractiveViewTruncationBanner across all 5 views', () => {
  const cases: Array<{ view: DeepScanViewKind; code: string }> = [
    { view: 'asset', code: 'ASSET_VIEW_SCAN_TRUNCATED' },
    { view: 'baseline', code: 'BASELINE_SCAN_TRUNCATED' },
    { view: 'lateral', code: 'LATERAL_SCAN_TRUNCATED' },
    { view: 'retro', code: 'RETRO_SCAN_TRUNCATED' },
    { view: 'cloud', code: 'CLOUD_VIEW_SCAN_TRUNCATED' },
  ];

  it.each(cases)(
    'renders "Run full scan (async)" button for $view ($code) and starts on click',
    ({ view, code }) => {
      const ctrl = makeController();
      render(
        <InteractiveViewTruncationBanner
          view={view}
          warnings={[makeWarning(code)]}
          deepScan={ctrl}
        />,
      );

      expect(screen.getByTestId(`${view}-truncation-banner`)).toBeTruthy();
      expect(screen.getByText(code)).toBeTruthy();
      const btn = screen.getByTestId('run-full-scan-btn');
      expect(btn.textContent).toContain('Run full scan (async)');
      fireEvent.click(btn);
      expect(ctrl.start).toHaveBeenCalledTimes(1);
    },
  );

  it('hides the retry button and renders ceiling-reached badge when deep scan itself hit ceiling', () => {
    const ctrl = makeController({ completedForCurrentScope: true });
    render(
      <InteractiveViewTruncationBanner
        view="cloud"
        warnings={[makeWarning('CLOUD_VIEW_SCAN_TRUNCATED', 'Cloud activity full scan reached the 250000-event safety ceiling')]}
        deepScan={ctrl}
        deepScanned
      />,
    );

    expect(screen.getByTestId('deep-scan-ceiling-badge').textContent).toContain(
      'Full scan ceiling reached',
    );
    expect(screen.queryByTestId('run-full-scan-btn')).toBeNull();
  });

  it('shows inline progress, Cancel, and Search jobs link while running', () => {
    const ctrl = makeController({
      status: 'running',
      jobId: 'sjob_deep_123',
      progress: { rows_scanned: 45_000, rows_total: 100_000, percent: 45, elapsed_ms: 3200 },
    });
    render(
      <InteractiveViewTruncationBanner
        view="lateral"
        warnings={[makeWarning('LATERAL_SCAN_TRUNCATED')]}
        deepScan={ctrl}
      />,
    );

    expect(screen.getByTestId('deep-scan-progress').textContent).toContain('45%');
    expect(screen.getByTestId('deep-scan-progress').textContent).toContain('sjob_deep_123');
    fireEvent.click(screen.getByTestId('deep-scan-cancel-btn'));
    expect(ctrl.cancel).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByTestId('deep-scan-open-jobs-btn'));
    expect(ctrl.openJobs).toHaveBeenCalledTimes(1);
  });

  it('shows retryable error state when the deep scan fails', () => {
    const ctrl = makeController({
      status: 'failed',
      error: 'Background worker timed out',
    });
    render(
      <InteractiveViewTruncationBanner
        view="asset"
        warnings={[makeWarning('WINDOW_CLAMPED')]}
        deepScan={ctrl}
      />,
    );

    expect(screen.getByTestId('deep-scan-error-state').textContent).toContain(
      'Background worker timed out',
    );
    const retryBtn = screen.getByTestId('run-full-scan-btn');
    expect(retryBtn.textContent).toContain('Retry full scan');
    fireEvent.click(retryBtn);
    expect(ctrl.start).toHaveBeenCalledTimes(1);
  });
});

describe('RetroTruncationBanner deep-scan gating', () => {
  it('offers "Run full scan (async)" when rows_truncated is true', () => {
    const ctrl = makeController();
    const retro: RetroResponse = {
      submode: 'list',
      axis: 'indicator',
      total_hosts: 100,
      rows_truncated: true,
      partial: true,
      warnings: [makeWarning('RETRO_SCAN_TRUNCATED')],
    };
    render(<RetroTruncationBanner data={retro} deepScan={ctrl} />);
    expect(screen.getByTestId('run-full-scan-btn')).toBeTruthy();
  });

  it('does NOT offer "Run full scan (async)" when only indicator source is unavailable', () => {
    const ctrl = makeController();
    const retro: RetroResponse = {
      submode: 'list',
      axis: 'indicator',
      total_hosts: 100,
      partial: true,
      warnings: [makeWarning('RETRO_INDICATOR_SOURCE_UNAVAILABLE', 'Feed file unreadable')],
    };
    render(<RetroTruncationBanner data={retro} deepScan={ctrl} />);
    expect(screen.getByTestId('retro-truncation-banner')).toBeTruthy();
    expect(screen.queryByTestId('run-full-scan-btn')).toBeNull();
  });

  it('shows ceiling-reached badge and suppresses button when RetroResponse.deep_scan is true', () => {
    const ctrl = makeController();
    const retro: RetroResponse = {
      submode: 'list',
      axis: 'indicator',
      total_hosts: 100,
      rows_truncated: true,
      partial: true,
      deep_scan: true,
      warnings: [makeWarning('RETRO_SCAN_TRUNCATED', 'Retro IOC full scan reached the 500000-row safety ceiling')],
    };
    render(<RetroTruncationBanner data={retro} deepScan={ctrl} />);
    expect(screen.getByTestId('deep-scan-ceiling-badge')).toBeTruthy();
    expect(screen.queryByTestId('run-full-scan-btn')).toBeNull();
  });
});

describe('useDeepScanJob end-to-end lifecycle & race safety', () => {
  it('dispatches searchAsync with deep_scan: true, polls progress, and hydrates via onComplete', async () => {
    const onComplete = vi.fn();
    const completedResult: SearchResponse = {
      results: [{ entity: 'web-01', entity_type: 'host', dimension: 'process_name', value: 'curl', count: 3, first_seen: '2026-12-14T00:00:00Z', coverage: 'full', baseline_unknown: false }],
      total_count: 1,
      execution_time_ms: 420,
      fields: [],
      display_type: 'baseline',
      deep_scan: true,
    };

    apiMocks.searchAsync.mockResolvedValueOnce({ job_id: 'sjob_42', status: 'queued' });
    apiMocks.getSearchJob
      .mockResolvedValueOnce({ job_id: 'sjob_42', status: 'queued', queue_position: 2 })
      .mockResolvedValueOnce({
        job_id: 'sjob_42',
        status: 'running',
        progress: { rows_scanned: 5000, rows_total: 10000, percent: 50, elapsed_ms: 1500 },
      })
      .mockResolvedValueOnce({
        job_id: 'sjob_42',
        status: 'completed',
        result: completedResult,
      });

    render(
      <DeepScanHarness
        view="baseline"
        query='device.hostname="web-01" | baseline window=7d'
        timeRange={TIME_RANGE}
        warnings={[makeWarning('BASELINE_SCAN_TRUNCATED')]}
        onComplete={onComplete}
      />,
    );

    fireEvent.click(screen.getByTestId('run-full-scan-btn'));

    await waitFor(() => expect(onComplete).toHaveBeenCalledTimes(1));

    expect(apiMocks.searchAsync).toHaveBeenCalledWith(
      expect.objectContaining({
        query: 'device.hostname="web-01" | baseline window=7d',
        time_range: TIME_RANGE,
        skip_histogram: true,
        skip_field_stats: true,
        priority: 'analytics',
        dataset: 'logs',
        deep_scan: true,
      }),
      expect.any(AbortSignal),
    );
    expect(onComplete).toHaveBeenCalledWith(
      completedResult,
      expect.objectContaining({ job_id: 'sjob_42', status: 'completed' }),
    );
  });

  it('cancels in-flight job cleanly via api.cancelSearchJob and lets analyst retry', async () => {
    const onComplete = vi.fn();
    const pollGate = deferred<SearchJobStatus>();
    apiMocks.searchAsync.mockResolvedValueOnce({ job_id: 'sjob_cancel_1', status: 'running' });
    apiMocks.getSearchJob.mockReturnValueOnce(pollGate.promise);
    apiMocks.cancelSearchJob.mockResolvedValueOnce({ cancelled: true });

    render(
      <DeepScanHarness
        view="asset"
        query='device.hostname="db-01" | asset'
        timeRange={TIME_RANGE}
        warnings={[makeWarning('ASSET_VIEW_SCAN_TRUNCATED')]}
        onComplete={onComplete}
      />,
    );

    fireEvent.click(screen.getByTestId('run-full-scan-btn'));
    await waitFor(() => expect(screen.getByTestId('deep-scan-cancel-btn')).toBeTruthy());

    fireEvent.click(screen.getByTestId('deep-scan-cancel-btn'));
    expect(apiMocks.cancelSearchJob).toHaveBeenCalledWith('sjob_cancel_1');
    expect(screen.getByTestId('deep-scan-error-state').textContent).toContain('Full scan cancelled');

    // Late resolution after cancel must be ignored.
    await act(async () => {
      pollGate.resolve({
        job_id: 'sjob_cancel_1',
        status: 'completed',
        result: { results: [], total_count: 0, execution_time_ms: 10, fields: [], deep_scan: true },
      });
      await Promise.resolve();
    });
    expect(onComplete).not.toHaveBeenCalled();
  });

  it('ignores stale completion when query or time range changes mid-flight', async () => {
    const onComplete = vi.fn();
    const pollGate = deferred<SearchJobStatus>();
    apiMocks.searchAsync.mockResolvedValueOnce({ job_id: 'sjob_stale_1', status: 'running' });
    apiMocks.getSearchJob.mockReturnValueOnce(pollGate.promise);

    const { rerender } = render(
      <DeepScanHarness
        view="lateral"
        query='device.hostname="host-a" | lateral'
        timeRange={TIME_RANGE}
        warnings={[makeWarning('LATERAL_SCAN_TRUNCATED')]}
        onComplete={onComplete}
      />,
    );

    fireEvent.click(screen.getByTestId('run-full-scan-btn'));
    await waitFor(() => expect(apiMocks.getSearchJob).toHaveBeenCalledWith('sjob_stale_1', expect.any(AbortSignal)));

    // Analyst switches to a different query mid-flight.
    rerender(
      <DeepScanHarness
        view="lateral"
        query='device.hostname="host-b" | lateral'
        timeRange={TIME_RANGE}
        warnings={[makeWarning('LATERAL_SCAN_TRUNCATED')]}
        onComplete={onComplete}
      />,
    );

    // State must reset cleanly to idle with the fresh button visible.
    expect(screen.getByTestId('run-full-scan-btn')).toBeTruthy();

    // Now the old job resolves — MUST NOT call onComplete!
    await act(async () => {
      pollGate.resolve({
        job_id: 'sjob_stale_1',
        status: 'completed',
        result: { results: [{ _display_type: 'lateral' }], total_count: 1, execution_time_ms: 50, fields: [], deep_scan: true },
      });
      await Promise.resolve();
    });

    expect(onComplete).not.toHaveBeenCalled();
  });

  it('handles job failure gracefully and supports retry', async () => {
    const onComplete = vi.fn();
    apiMocks.searchAsync
      .mockResolvedValueOnce({ job_id: 'sjob_fail_1', status: 'running' })
      .mockResolvedValueOnce({ job_id: 'sjob_retry_2', status: 'running' });
    apiMocks.getSearchJob
      .mockResolvedValueOnce({ job_id: 'sjob_fail_1', status: 'failed', error: 'Query timed out' })
      .mockResolvedValueOnce({
        job_id: 'sjob_retry_2',
        status: 'completed',
        result: { results: [], total_count: 0, execution_time_ms: 100, fields: [], deep_scan: true },
      });

    render(
      <DeepScanHarness
        view="cloud"
        query='| cloud'
        timeRange={TIME_RANGE}
        warnings={[makeWarning('CLOUD_VIEW_SCAN_TRUNCATED')]}
        onComplete={onComplete}
      />,
    );

    fireEvent.click(screen.getByTestId('run-full-scan-btn'));
    await waitFor(() =>
      expect(screen.getByTestId('deep-scan-error-state').textContent).toContain('Query timed out'),
    );
    expect(onComplete).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId('run-full-scan-btn'));
    await waitFor(() => expect(onComplete).toHaveBeenCalledTimes(1));
  });

  it('clears sticky completion state and aborts in-flight jobs when runRevision bumps on the same scope', async () => {
    const onComplete = vi.fn();
    apiMocks.searchAsync.mockResolvedValueOnce({ job_id: 'sjob_rev_1', status: 'running' });
    apiMocks.getSearchJob.mockResolvedValueOnce({
      job_id: 'sjob_rev_1',
      status: 'completed',
      result: {
        results: [{ _display_type: 'baseline' }],
        total_count: 1,
        execution_time_ms: 80,
        fields: [],
        deep_scan: true,
        warnings: [makeWarning('BASELINE_SCAN_TRUNCATED')],
      },
    });

    const { rerender } = render(
      <DeepScanHarness
        view="baseline"
        query='device.hostname="web-01" | baseline window=7d'
        timeRange={TIME_RANGE}
        warnings={[makeWarning('BASELINE_SCAN_TRUNCATED')]}
        runRevision={1}
        onComplete={onComplete}
      />,
    );

    // Complete deep scan on runRevision=1 -> ceiling badge shown, button hidden.
    fireEvent.click(screen.getByTestId('run-full-scan-btn'));
    await waitFor(() => expect(onComplete).toHaveBeenCalledTimes(1));
    expect(screen.getByTestId('deep-scan-ceiling-badge')).toBeTruthy();
    expect(screen.queryByTestId('run-full-scan-btn')).toBeNull();

    // User clicks Refresh / re-runs the exact same query & pinned time range -> runRevision bumps.
    rerender(
      <DeepScanHarness
        view="baseline"
        query='device.hostname="web-01" | baseline window=7d'
        timeRange={TIME_RANGE}
        warnings={[makeWarning('BASELINE_SCAN_TRUNCATED')]}
        runRevision={2}
        resultDeepScanned={false}
        onComplete={onComplete}
      />,
    );
    expect(screen.queryByTestId('deep-scan-ceiling-badge')).toBeNull();
    expect(screen.getByTestId('run-full-scan-btn')).toBeTruthy();

    // Start a second deep scan and bump runRevision mid-flight -> stale completion must be ignored.
    const pollGate = deferred<SearchJobStatus>();
    apiMocks.searchAsync.mockResolvedValueOnce({ job_id: 'sjob_rev_2', status: 'running' });
    apiMocks.getSearchJob.mockReturnValueOnce(pollGate.promise);
    fireEvent.click(screen.getByTestId('run-full-scan-btn'));
    await waitFor(() =>
      expect(apiMocks.getSearchJob).toHaveBeenCalledWith('sjob_rev_2', expect.any(AbortSignal)),
    );

    rerender(
      <DeepScanHarness
        view="baseline"
        query='device.hostname="web-01" | baseline window=7d'
        timeRange={TIME_RANGE}
        warnings={[makeWarning('BASELINE_SCAN_TRUNCATED')]}
        runRevision={3}
        resultDeepScanned={false}
        onComplete={onComplete}
      />,
    );
    expect(screen.getByTestId('run-full-scan-btn')).toBeTruthy();

    await act(async () => {
      pollGate.resolve({
        job_id: 'sjob_rev_2',
        status: 'completed',
        result: { results: [], total_count: 0, execution_time_ms: 40, fields: [], deep_scan: true },
      });
      await Promise.resolve();
    });
    expect(onComplete).toHaveBeenCalledTimes(1);
  });
});

describe('View integration: inline banners & embedded deep-scan hydration', () => {
  it('BaselineView renders truncation banner with Run full scan button', () => {
    const ctrl = makeController();
    render(
      <BaselineView
        results={[
          {
            id: 'b-1',
            timestamp: new Date('2026-12-14T00:00:00Z'),
            source: 'baseline',
            fields: {
              entity: 'web-01',
              entity_type: 'host',
              dimension: 'process_name',
              value: 'curl',
              count: 4,
              first_seen: '2026-12-14T00:00:00Z',
              coverage: 'full',
              baseline_unknown: false,
            },
          },
        ]}
        warnings={[makeWarning('BASELINE_SCAN_TRUNCATED')]}
        deepScan={ctrl}
      />,
    );

    expect(screen.getByTestId('baseline-truncation-banner')).toBeTruthy();
    fireEvent.click(screen.getByTestId('run-full-scan-btn'));
    expect(ctrl.start).toHaveBeenCalledTimes(1);
  });

  it('LateralView renders truncation banner when graph.summary.truncated is true (even without top-level warnings)', () => {
    const ctrl = makeController();
    render(
      <LateralView
        results={[
          {
            id: 'lat-0',
            timestamp: new Date('2026-12-14T00:00:00Z'),
            source: 'lateral',
            fields: {
              _display_type: 'lateral',
              _lateral_truncated: true,
              _lateral_graph: {
                nodes: [
                  { id: 'host:web-01', type: 'host', hop: 0, label: 'web-01', sub: '10.0.0.1', band: 'low', role: 'seed', firstSeen: '2026-12-14T00:00:00Z', events: 2 },
                ],
                edges: [],
                critical_path: ['host:web-01'],
                critical_edges: [],
                evidence: {},
                summary: {
                  seed: { kind: 'host', id: 'web-01' },
                  method: 'auto',
                  maxHops: 3,
                  windowLabel: '24h',
                  windowStart: TIME_RANGE.start,
                  windowEnd: TIME_RANGE.end,
                  hops: 1,
                  nodes: 1,
                  edges: 0,
                  reachCritical: 0,
                  reachCrown: 0,
                  deadEnds: 0,
                  truncated: true,
                  originalNodes: 1,
                },
              },
            },
          },
        ]}
        query='device.hostname="web-01" | lateral'
        deepScan={ctrl}
      />,
    );

    expect(screen.getByTestId('lateral-truncation-banner')).toBeTruthy();
    fireEvent.click(screen.getByTestId('run-full-scan-btn'));
    expect(ctrl.start).toHaveBeenCalledTimes(1);
  });

  it('RetroView hydrates directly from embedded _retro_response without re-calling /api/search/retro', async () => {
    const embedded: RetroResponse = {
      submode: 'summary',
      axis: 'indicator',
      total_hosts: 50,
      deep_scan: true,
      indicator: {
        type: 'ip',
        value: '198.51.100.77',
        source: 'query',
        campaign: null,
        confidence: 0,
        hits: 42,
        first_seen: '2026-12-01T00:00:00Z',
        last_seen: '2026-12-14T00:00:00Z',
        matched_fields: [['dst_endpoint.ip', 42]],
        distinct_hosts: 2,
        total_hosts: 50,
        verdict: 'rare',
        top_entities: [{ id: 'web-01', hits: 42, kind: 'asset' }],
      },
    };

    render(
      <TooltipProvider>
        <RetroView
          results={[
            {
              id: 'retro-marker',
              timestamp: new Date('2026-12-14T00:00:00Z'),
              source: 'retro',
              fields: {
                _display_type: 'retro',
                _retro_submode: 'summary',
                _retro_axis: 'indicator',
                _retro_indicator: '198.51.100.77',
                _retro_response: embedded,
              },
            },
          ]}
          query='ioc="198.51.100.77" | retro'
          timeRange={TIME_RANGE}
          deepScanned
        />
      </TooltipProvider>,
    );

    await waitFor(() => expect(screen.getAllByText('42').length).toBeGreaterThan(0));
    // Must hydrate in-place from the async deep_scan result instead of calling capped sync /api/search/retro.
    expect(apiMocks.getRetro).not.toHaveBeenCalled();
    expect(screen.queryByTestId('retro-truncation-banner')).toBeNull();
  });

  it('RetroView loadMore after 100-row embedded deep-scan list requests offset=100 and preserves deep_scan', async () => {
    const embeddedRows = Array.from({ length: 100 }, (_, i) => ({
      value: `198.51.100.${i + 1}`,
      type: 'ip',
      hits: 100 - i,
      hosts: 2,
      total_hosts: 50,
      first_seen: '2026-12-01T00:00:00Z',
      last_seen: '2026-12-14T00:00:00Z',
      field: 'dst_endpoint.ip',
      verdict: 'rare' as const,
    }));
    const embedded: RetroResponse = {
      submode: 'list',
      axis: 'indicator',
      total_hosts: 50,
      total_indicators: 150,
      has_more: true,
      rows_truncated: true,
      partial: true,
      deep_scan: true,
      warnings: [makeWarning('RETRO_SCAN_TRUNCATED', 'Retro full scan hit ceiling')],
      rows: embeddedRows,
    };
    apiMocks.getRetro.mockResolvedValueOnce({
      submode: 'list',
      axis: 'indicator',
      total_hosts: 50,
      total_indicators: 150,
      has_more: false,
      rows_truncated: true,
      partial: true,
      warnings: [makeWarning('RETRO_SCAN_TRUNCATED')],
      rows: [
        {
          value: '203.0.113.101',
          type: 'ip',
          hits: 1,
          hosts: 1,
          total_hosts: 50,
          first_seen: '2026-12-01T00:00:00Z',
          last_seen: '2026-12-14T00:00:00Z',
          field: 'dst_endpoint.ip',
          verdict: 'rare',
        },
      ],
    });

    render(
      <TooltipProvider>
        <RetroView
          results={[
            {
              id: 'retro-list-marker',
              timestamp: new Date('2026-12-14T00:00:00Z'),
              source: 'retro',
              fields: {
                _display_type: 'retro',
                _retro_submode: 'list',
                _retro_axis: 'indicator',
                _retro_response: embedded,
              },
            },
          ]}
          query='feed="threat-ips" | retro'
          timeRange={TIME_RANGE}
          deepScan={makeController()}
          deepScanned
        />
      </TooltipProvider>,
    );

    await waitFor(() => expect(screen.getByTestId('retro-truncation-banner')).toBeTruthy());
    expect(screen.getByTestId('deep-scan-ceiling-badge')).toBeTruthy();

    // Click "Load more" — must advance offset to 100 (actual loaded count), NOT 50!
    const loadMoreBtn = screen.getByRole('button', { name: /load more/i });
    fireEvent.click(loadMoreBtn);

    await waitFor(() => expect(apiMocks.getRetro).toHaveBeenCalledTimes(1));
    expect(apiMocks.getRetro).toHaveBeenCalledWith(
      expect.objectContaining({ offset: 100, limit: 50 }),
      undefined,
    );
    // Deep-scan ceiling badge stays active after continuation page appends.
    expect(screen.getByTestId('deep-scan-ceiling-badge')).toBeTruthy();
    expect(screen.queryByTestId('run-full-scan-btn')).toBeNull();
  });

  it('LateralView uses deep-scan ceiling copy in fallback banner when deepScanned is true', () => {
    render(
      <LateralView
        results={[
          {
            id: 'lat-deep',
            timestamp: new Date('2026-12-14T00:00:00Z'),
            source: 'lateral',
            fields: {
              _display_type: 'lateral',
              _lateral_truncated: true,
              _lateral_graph: {
                nodes: [
                  { id: 'host:web-01', type: 'host', hop: 0, label: 'web-01', sub: '10.0.0.1', band: 'low', role: 'seed', firstSeen: '2026-12-14T00:00:00Z', events: 2 },
                ],
                edges: [],
                critical_path: ['host:web-01'],
                critical_edges: [],
                evidence: {},
                summary: {
                  seed: { kind: 'host', id: 'web-01' },
                  method: 'auto',
                  maxHops: 3,
                  windowLabel: '24h',
                  windowStart: TIME_RANGE.start,
                  windowEnd: TIME_RANGE.end,
                  hops: 1,
                  nodes: 1,
                  edges: 0,
                  reachCritical: 0,
                  reachCrown: 0,
                  deadEnds: 0,
                  truncated: true,
                  originalNodes: 1,
                },
              },
            },
          },
        ]}
        query='device.hostname="web-01" | lateral'
        deepScan={makeController()}
        deepScanned
      />,
    );

    const banner = screen.getByTestId('lateral-truncation-banner');
    expect(banner.textContent).toContain('Deep-scan hop or edge safety ceilings were reached');
    expect(screen.getByTestId('deep-scan-ceiling-badge')).toBeTruthy();
    expect(screen.queryByTestId('run-full-scan-btn')).toBeNull();
  });

  it('AssetView renders truncation banner and hydrates directly from embedded _asset_dossier without calling getAssetDossier', async () => {
    const ctrl = makeController();
    apiMocks.getEntityContext.mockResolvedValue({ risk: null, alerts: [], alert_count: 0 });
    const embeddedDossier: AssetDossierResponse = {
      identity: {
        hostname: 'db-prod-01',
        ip: '10.10.1.50',
        mac: null,
        user: null,
        vendor_product: null,
        first_seen_in_range: '2026-12-13T00:00:00Z',
        last_seen_in_range: '2026-12-14T00:00:00Z',
        log_sources: [],
        domain: 'corp.local',
      },
      timeline: { buckets: 12, lanes: [], points: [] },
      processes: { unique: 5, rare: 0, unsigned: 0, from_office: 0, top: [], rare_list: [] },
      network: { total_conns: 2, bytes_in: 0, bytes_out: 0, unique_dsts: 1, new_domains: 0, top_dsts: [], rare_countries: [] },
      auth: { success: 1, failure: 0, interactive: 1, network: 0, lateral: 0, recent: [] },
      files: { writes: 0, sensitive: 0, exec: 0, recent: [] },
      dns: { queries: 0, unique: 0, nx: 0, rare_tlds: 0, top: [] },
    };

    render(
      <TooltipProvider>
        <AssetView
          results={[
            {
              id: 'asset-0',
              timestamp: new Date('2026-12-14T00:00:00Z'),
              source: 'asset',
              fields: {
                _display_type: 'asset',
                _asset_profile: {
                  primary_identifier: { field: 'device.hostname', value: 'db-prod-01' },
                  identities: [{ hostname: 'db-prod-01', ip: '10.10.1.50' }],
                  first_seen: null,
                  last_seen: null,
                },
                _asset_dossier: embeddedDossier,
                _asset_events: [],
                _asset_pagination: {
                  total_count: 0,
                  offset: 0,
                  limit: 200,
                  has_more: false,
                  facets: { source_type: [], event_kind: [], user: [] },
                },
              },
            },
          ]}
          timeRange={TIME_RANGE}
          warnings={[makeWarning('WINDOW_CLAMPED', 'Asset view full scan reached the 72h safety ceiling')]}
          deepScan={ctrl}
          deepScanned
        />
      </TooltipProvider>,
    );

    await waitFor(() => expect(screen.getByTestId('asset-truncation-banner')).toBeTruthy());
    expect(screen.getByTestId('deep-scan-ceiling-badge')).toBeTruthy();
    expect(screen.queryByTestId('run-full-scan-btn')).toBeNull();
    expect(apiMocks.getAssetDossier).not.toHaveBeenCalled();
    expect(apiMocks.getAssetEvents).not.toHaveBeenCalled();
  });

  it('AssetView stream loadMore after deep-scan hydration preserves lifted total_count and facets', async () => {
    apiMocks.getEntityContext.mockResolvedValue({ risk: null, alerts: [], alert_count: 0 });
    const embeddedDossier: AssetDossierResponse = {
      identity: {
        hostname: 'db-prod-01',
        ip: '10.10.1.50',
        mac: null,
        user: null,
        vendor_product: null,
        first_seen_in_range: '2026-12-13T00:00:00Z',
        last_seen_in_range: '2026-12-14T00:00:00Z',
        log_sources: [],
        domain: 'corp.local',
      },
      timeline: { buckets: 12, lanes: [], points: [] },
      processes: { unique: 5, rare: 0, unsigned: 0, from_office: 0, top: [], rare_list: [] },
      network: { total_conns: 2, bytes_in: 0, bytes_out: 0, unique_dsts: 1, new_domains: 0, top_dsts: [], rare_countries: [] },
      auth: { success: 1, failure: 0, interactive: 1, network: 0, lateral: 0, recent: [] },
      files: { writes: 0, sensitive: 0, exec: 0, recent: [] },
      dns: { queries: 0, unique: 0, nx: 0, rare_tlds: 0, top: [] },
    };
    apiMocks.getAssetEvents.mockResolvedValueOnce({
      events: [
        {
          id: 'ev-2',
          timestamp: '2026-12-14T00:01:00Z',
          source_type: 'sysmon',
          event_kind: 'PROCESS',
          user: 'alice',
          message: 'second page event',
        },
      ],
      total_count: 10_000,
      offset: 1,
      limit: 100,
      has_more: false,
      facets: {
        source_type: [['sysmon', 100]],
        event_kind: [['PROCESS', 100]],
        user: [['alice', 100]],
      },
    });

    render(
      <TooltipProvider>
        <AssetView
          results={[
            {
              id: 'asset-stream-deep',
              timestamp: new Date('2026-12-14T00:00:00Z'),
              source: 'asset',
              fields: {
                _display_type: 'asset',
                _asset_profile: {
                  primary_identifier: { field: 'device.hostname', value: 'db-prod-01' },
                  identities: [{ hostname: 'db-prod-01', ip: '10.10.1.50' }],
                  first_seen: null,
                  last_seen: null,
                },
                _asset_dossier: embeddedDossier,
                _asset_events: [
                  {
                    id: 'ev-1',
                    timestamp: '2026-12-14T00:00:00Z',
                    source_type: 'sysmon',
                    event_kind: 'PROCESS',
                    user: 'alice',
                    message: 'first deep event',
                  },
                ],
                _asset_pagination: {
                  total_count: 45_000,
                  offset: 0,
                  limit: 200,
                  has_more: true,
                  facets: {
                    source_type: [['sysmon', 45_000]],
                    event_kind: [['PROCESS', 45_000]],
                    user: [['alice', 45_000]],
                  },
                },
              },
            },
          ]}
          timeRange={TIME_RANGE}
          deepScan={makeController()}
          deepScanned
        />
      </TooltipProvider>,
    );

    // AssetStream is rendered inline inside AssetView with the lifted deep-scan total_count.
    const loadMoreBtn = await screen.findByRole('button', { name: /load \d+ more/i });
    expect(document.body.textContent).toMatch(/1 of 45,?000 loaded/);

    fireEvent.click(loadMoreBtn);
    await waitFor(() => expect(apiMocks.getAssetEvents).toHaveBeenCalledTimes(1));
    // Lifted 45000 total_count from deep scan must NOT be clobbered by 10000 interactive cap!
    expect(document.body.textContent).toMatch(/2 of 45,?000 loaded/);
  });

  it('CloudOverviewView and CloudPrincipalDossier render truncation banners and hydrate embedded deep-scan payloads', async () => {
    const ctrl = makeController();
    const initialOverview: CloudOverviewResponse = {
      header: {
        org: 'acme',
        org_id: 'org-1',
        window_label: '24h',
        accounts: 1,
        principals: 2,
        regions: 1,
        providers: [{ id: 'aws', label: 'AWS', events: 150 }],
        events_total: 150,
        events_failed: 0,
        events_denied: 0,
        open_alerts: { critical: 0, high: 0, medium: 0 },
        posture_score: 12,
        posture_delta: 0,
        posture_reason: null,
      },
      accounts: [],
      risky_principals: [],
      timeline: { label: '24h', buckets: 12, lanes: [], points: [], markers: [] },
      anomalies: [],
      service_health: [],
      changes: [],
    };

    const { unmount } = render(
      <TooltipProvider>
        <CloudOverviewView
          timeRange={TIME_RANGE}
          query="| cloud"
          initialOverview={initialOverview}
          warnings={[makeWarning('CLOUD_VIEW_SCAN_TRUNCATED')]}
          deepScan={ctrl}
        />
      </TooltipProvider>,
    );

    await waitFor(() => expect(screen.getByTestId('cloud-truncation-banner')).toBeTruthy());
    expect(apiMocks.getCloudOverview).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId('run-full-scan-btn'));
    expect(ctrl.start).toHaveBeenCalledTimes(1);
    unmount();

    const initialDossier: CloudDossierResponse = {
      identity: {
        id: 'alice@corp.local',
        principal_type: 'iam_user',
        arn: null,
        account: '111122223333',
        account_name: 'prod',
        first_seen: '2026-12-01T00:00:00Z',
        last_seen: '2026-12-14T00:00:00Z',
        created_by: null,
        key_age_days: null,
        mfa: true,
        mfa_policy_required: true,
        console: true,
        api_only: false,
        assumed_roles: [],
        groups: [],
        tags: [],
        user_agents: [],
        ips: [],
      },
      window_label: '24h',
      facets: { provider: [], service: [], region: [], account: [], resource_type: [], change_type: [] },
      risk: { score: 10, band: 'low', delta: 0, factors: [] },
      auth_posture: {
        total_principals: 1,
        with_mfa: 1,
        without_mfa: 0,
        privileged_without_mfa: 0,
        privileged_calls_without_mfa: 0,
        console_logins: 1,
        console_logins_without_mfa: 0,
        api_key_only_principals: 0,
        oldest_key_days: 0,
        principals: [],
      },
      assume_chain: {
        origin_label: 'alice@corp.local',
        origin_account: '111122223333',
        origin_ip: null,
        origin_first_at: null,
        origin_note: null,
        hops: [],
        key_actions: [],
      },
      timeline: { label: '24h', buckets: 12, lanes: [], points: [], markers: [] },
      regions: [],
      top_actions: [],
      top_resources: [],
      error_rate: { events_total: 12, events_allowed: 12, events_failed: 0, events_denied: 0, top_errors: [] },
      stream: [],
    };

    render(
      <TooltipProvider>
        <CloudPrincipalDossier
          principal="alice@corp.local"
          account="111122223333"
          timeRange={TIME_RANGE}
          query='| cloud principal="alice@corp.local"'
          initialDossier={initialDossier}
          warnings={[makeWarning('CLOUD_VIEW_SCAN_TRUNCATED')]}
          deepScan={ctrl}
          deepScanned
        />
      </TooltipProvider>,
    );

    await waitFor(() => expect(screen.getByTestId('cloud-truncation-banner')).toBeTruthy());
    expect(apiMocks.getCloudDossier).not.toHaveBeenCalled();
    expect(screen.getByTestId('deep-scan-ceiling-badge')).toBeTruthy();
    expect(screen.queryByTestId('run-full-scan-btn')).toBeNull();
  });
});
