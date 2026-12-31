// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import type { ReactNode } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

import { SloEditorDialog } from './SloEditorDialog';
import { SyntheticEditorDialog } from './SyntheticEditorDialog';
import { MetricMonitorDialog } from './MetricMonitorDialog';
import { MetricViz } from './MetricViz';
import { LatencyScatter, REDChart, Sparkline } from './charts';
import {
  TraceWaterfall,
  buildTraceLogsHref,
  formatAttrValue,
  parseSpanEvents,
} from './TraceWaterfall';
import { fmtAgo } from './format';
import { bucketStepSecs } from '@/pages/observability/ServiceDetail';
import { TracesTab, normalizeCursorRFC3339 } from '@/pages/observability/tabs/TracesTab';
import { SyntheticsTab } from '@/pages/observability/tabs/SyntheticsTab';
import { ServicesTab } from '@/pages/observability/tabs/ServicesTab';
import { InfraTab } from '@/pages/observability/tabs/InfraTab';
import { ObservabilityConsole } from '@/pages/observability/ObservabilityConsole';
import type { OtelSpan } from '@/lib/api/types';

// ResizeObserver polyfill for jsdom chart tests
class MockResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}
if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = MockResizeObserver as unknown as typeof ResizeObserver;
}

const mocks = vi.hoisted(() => ({
  listTraces: vi.fn(),
  getTrace: vi.fn(),
  listSynthetics: vi.fn(),
  deleteSynthetic: vi.fn(),
  updateSynthetic: vi.fn(),
  listServices: vi.fn(),
  listInfraHosts: vi.fn(),
  updateMetricMonitor: vi.fn(),
  perms: new Set<string>(['search:execute', 'alerts:view', 'settings:system']),
}));

vi.mock('@/lib/api', () => ({
  api: {
    observability: {
      listTraces: mocks.listTraces,
      getTrace: mocks.getTrace,
      listSynthetics: mocks.listSynthetics,
      deleteSynthetic: mocks.deleteSynthetic,
      updateSynthetic: mocks.updateSynthetic,
      listServices: mocks.listServices,
      getInfraHosts: mocks.listInfraHosts,
      updateMetricMonitor: mocks.updateMetricMonitor,
    },
  },
  ApiClientError: class extends Error {},
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mocks.perms.has(p),
  }),
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: {} }),
}));
vi.mock('@/hooks/use-telemetry-availability', () => ({
  useTelemetryAvailability: () => ({ loading: false, telemetry: null, unavailable: false }),
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/components/ui/date-time-range-picker', () => ({ DateTimeRangePicker: () => null }));
vi.mock('@/components/ui/confirm-dialog', () => ({
  ConfirmDialog: ({ open, onConfirm }: { open: boolean; onConfirm: () => void }) =>
    open ? <button onClick={onConfirm}>Confirm Delete</button> : null,
}));
vi.mock('@/components/ui/sheet', () => ({
  Sheet: ({ open, children }: { open: boolean; children: ReactNode }) => (open ? <div>{children}</div> : null),
  SheetContent: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  SheetHeader: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  SheetTitle: ({ children }: { children: ReactNode }) => <h2>{children}</h2>,
  SheetDescription: ({ children }: { children: ReactNode }) => <p>{children}</p>,
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  mocks.perms = new Set(['search:execute', 'alerts:view', 'settings:system']);
});

const RANGE = { start: '2026-10-18T00:00:00Z', end: '2026-10-18T01:00:00Z' };
const TIME_VAL = { type: 'preset' as const, preset: 'Last 1 hour' as const };

describe('RC16 Observability UI fixes', () => {
  it('SloEditorDialog enforces backend MAX_WINDOW_DAYS = 30', async () => {
    const onSubmit = vi.fn().mockResolvedValue({});
    render(<SloEditorDialog open onOpenChange={vi.fn()} onSubmit={onSubmit} />);

    fireEvent.change(screen.getByLabelText(/Name/i), { target: { value: 'API avail' } });
    fireEvent.change(screen.getByLabelText(/Service/i), { target: { value: 'checkout' } });
    const winInput = screen.getByLabelText(/Window \(days\)/i) as HTMLInputElement;
    expect(winInput.max).toBe('30');

    fireEvent.change(winInput, { target: { value: '45' } });
    expect(screen.getByText('1–30 days.')).toBeTruthy();
    const createBtn = screen.getByRole('button', { name: /Create SLO/i }) as HTMLButtonElement;
    expect(createBtn.disabled).toBe(true);

    fireEvent.change(winInput, { target: { value: '30' } });
    expect(createBtn.disabled).toBe(false);
    fireEvent.click(createBtn);
    await waitFor(() =>
      expect(onSubmit).toHaveBeenCalledWith(expect.objectContaining({ window_days: 30 })),
    );
  });

  it('SyntheticEditorDialog exposes timeout_secs (1..120) and submits it', async () => {
    const onSubmit = vi.fn().mockResolvedValue({});
    render(<SyntheticEditorDialog open onOpenChange={vi.fn()} onSubmit={onSubmit} />);

    fireEvent.change(screen.getByLabelText(/Name/i), { target: { value: 'Health' } });
    fireEvent.change(screen.getByLabelText(/Target URL/i), { target: { value: 'https://example.com/health' } });
    const timeoutInput = screen.getByLabelText(/Timeout \(s\)/i) as HTMLInputElement;
    fireEvent.change(timeoutInput, { target: { value: '200' } });
    expect(screen.getByText('1–120 seconds.')).toBeTruthy();
    const submitBtn = screen.getByRole('button', { name: /Create check/i }) as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(true);

    fireEvent.change(timeoutInput, { target: { value: '25' } });
    expect(submitBtn.disabled).toBe(false);
    fireEvent.click(submitBtn);
    await waitFor(() =>
      expect(onSubmit).toHaveBeenCalledWith(expect.objectContaining({ timeout_secs: 25 })),
    );
  });

  it('SyntheticsTab surfaces delete failure banner and gates controls on settings:system', async () => {
    mocks.listSynthetics.mockResolvedValue({
      checks: [{
        id: 'syn_1', name: 'Health', check_type: 'http', target_url: 'https://example.com',
        interval_secs: 60, expected_status: 200, timeout_secs: 10, enabled: true,
        has_runs: true, uptime_pct: 99.95, p50_latency_ms: 42, history: [],
      }],
    });
    mocks.deleteSynthetic.mockRejectedValue(new Error('delete denied'));

    render(
      <SyntheticsTab timeRange={TIME_VAL} apiTimeRange={RANGE} onOpenService={vi.fn()} onOpenTrace={vi.fn()} />,
    );
    fireEvent.click(await screen.findByTitle('Delete check'));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm Delete' }));
    expect(await screen.findByText('delete denied')).toBeTruthy();

    cleanup();
    mocks.perms = new Set(['search:execute']);
    render(
      <SyntheticsTab timeRange={TIME_VAL} apiTimeRange={RANGE} onOpenService={vi.fn()} onOpenTrace={vi.fn()} />,
    );
    expect(await screen.findByText('Health')).toBeTruthy();
    expect(screen.queryByRole('button', { name: /New check/i })).toBeNull();
    expect(screen.queryByTitle('Edit check')).toBeNull();
    expect(screen.queryByTitle('Delete check')).toBeNull();
  });

  it('ServiceDetail bucketStepSecs uses GCD across sparse gaps instead of points[1]-points[0]', () => {
    // Gap of 300s between bucket 0 and 1, then normal 60s buckets afterwards!
    const sparse = [
      { t: '2026-10-18T00:00:00Z', v: 10 },
      { t: '2026-10-18T00:05:00Z', v: 20 },
      { t: '2026-10-18T00:06:00Z', v: 30 },
    ];
    expect(bucketStepSecs(sparse)).toBe(60);
    expect(bucketStepSecs([{ t: '2026-10-18T00:00:00Z', v: 5 }], 60)).toBe(60);
  });

  it('ServicesTab grid view plots distinct Error% and p95 sparklines instead of request_count', async () => {
    mocks.listServices.mockResolvedValue({
      services: [{
        service: 'checkout',
        request_count: 1000,
        rate_per_sec: 12.5,
        error_rate: 0.05,
        p50_ms: 40,
        p95_ms: 450,
        p99_ms: 900,
        health: 'warn',
        sparkline: [
          { t: '2026-10-18T00:00:00Z', v: 100, error_rate: 0.0, p95_ms: 50 },
          { t: '2026-10-18T00:01:00Z', v: 200, error_rate: 0.5, p95_ms: 400 },
          { t: '2026-10-18T00:02:00Z', v: 100, error_rate: 0.1, p95_ms: 100 },
        ],
      }],
      total: 1,
      has_more: false,
    });
    const { container } = render(
      <ServicesTab timeRange={TIME_VAL} apiTimeRange={RANGE} onOpenService={vi.fn()} onOpenTrace={vi.fn()} />,
    );
    await screen.findByText('checkout');
    fireEvent.click(screen.getByRole('button', { name: 'grid view' }));
    const paths = Array.from(container.querySelectorAll('svg path[fill="none"]')).map((p) => p.getAttribute('d'));
    // rps, err, p95 sparklines must NOT all have identical path coordinates!
    expect(paths.length).toBeGreaterThanOrEqual(3);
    expect(new Set(paths).size).toBeGreaterThanOrEqual(2);
  });

  it('MetricMonitorDialog enforces window_secs >= eval_interval_secs and preserves custom durations', () => {
    render(
      <MetricMonitorDialog
        open
        onOpenChange={vi.fn()}
        monitor={{
          id: 'mon_custom',
          name: 'Custom cadence',
          metric_name: 'cpu.usage',
          service_name: 'checkout',
          agg: 'avg',
          group_by: undefined,
          filters: [],
          comparator: 'gt',
          threshold: 0.8,
          window_secs: 120,
          eval_interval_secs: 300,
          enabled: true,
          created_at: '2026-10-18T00:00:00Z',
          updated_at: '2026-10-18T00:00:00Z',
        }}
      />,
    );
    expect(screen.getByText(/Evaluation window must be at least as long as the check interval/i)).toBeTruthy();
    expect((screen.getByRole('button', { name: /Save changes/i }) as HTMLButtonElement).disabled).toBe(true);
    // Radix also renders a hidden native option inside the form.
    expect(screen.getAllByText(/2 min \(custom\)/).length).toBeGreaterThan(0);
  });

  it('TracesTab preserves nanosecond cursor precision and renders error + Retry banner on fetch failure', async () => {
    // Nanosecond precision must NOT be truncated by Date.toISOString()!
    expect(normalizeCursorRFC3339('2026-10-18T00:12:34.123456789Z')).toBe('2026-10-18T00:12:34.123456789Z');
    expect(normalizeCursorRFC3339('2026-10-18 00:12:34.987654321')).toBe('2026-10-18T00:12:34.987654321Z');

    mocks.listTraces.mockRejectedValue(new Error('search backend unreachable'));
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <TracesTab timeRange={TIME_VAL} apiTimeRange={RANGE} onOpenService={vi.fn()} onOpenTrace={vi.fn()} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('search backend unreachable');
    expect(screen.queryByText(/No traces match/)).toBeNull();
    expect(screen.getAllByRole('button', { name: /Retry/i }).length).toBeGreaterThan(0);
  });

  it('TraceWaterfall surfaces truncation banner, nested JSON, span events, and normalized correlation_uid pivot', () => {
    const href = buildTraceLogsHref('ABCDEF0123456789"bad', Date.parse('2026-10-18T00:30:00Z'), 150);
    expect(href).toContain('trace_id%3D%27abcdef0123456789%22bad%27+OR+metadata.correlation_uid%3D%27abcdef0123456789%22bad%27');
    // A `*` in the id is text, not a wildcard (the parser side is nanosiem-query/tests/npl_pivots.rs).
    expect(new URLSearchParams(buildTraceLogsHref('ABC*', 0, 0).split('#')[1]).get('q')).toBe(
      'trace_id IN ("abc*") OR metadata.correlation_uid IN ("abc*")',
    );
    expect(formatAttrValue({ nested: [1, 2] })).toBe('{"nested":[1,2]}');

    const events = parseSpanEvents(JSON.stringify([
      {
        name: 'exception',
        timestamp: '2026-10-18T00:30:00.100Z',
        attributes: {
          'exception.type': 'TimeoutError',
          'exception.stacktrace': 'at handler (app.ts:10)\nat main (index.ts:2)',
        },
      },
    ]));
    expect(events).toHaveLength(1);
    expect(events[0].name).toBe('exception');

    const span: OtelSpan = {
      trace_id: 'abcd1234',
      span_id: 'span1',
      parent_span_id: '',
      start_time: '2026-10-18T00:30:00.000Z',
      end_time: '2026-10-18T00:30:00.200Z',
      duration_ns: 200_000_000,
      service_name: 'billing',
      span_name: 'POST /charge',
      span_kind: 'SERVER',
      status_code: 'ERROR',
      status_message: 'gateway timeout',
      attributes: { payload: { retries: 3 } },
      resource_attributes: { 'k8s.pod.name': 'billing-0' },
      events: JSON.stringify([
        {
          name: 'exception',
          timestamp: '2026-10-18T00:30:00.100Z',
          attributes: { 'exception.type': 'TimeoutError', 'exception.message': 'upstream timed out' },
        },
      ]),
      src_ip: '',
      dest_ip: '',
      user: '',
      host: '',
    };

    render(
      <MemoryRouter>
        <TraceWaterfall traceId="abcd1234" spans={[span]} truncated onBack={vi.fn()} />
      </MemoryRouter>,
    );
    expect(screen.getByRole('status').textContent).toContain('Trace truncated');
    fireEvent.click(screen.getByText('POST /charge'));
    expect(screen.getByText('{"retries":3}')).toBeTruthy();
    expect(screen.getByText('Events (1)')).toBeTruthy();
    expect(screen.getByText('TimeoutError')).toBeTruthy();
    expect(screen.getByText('upstream timed out')).toBeTruthy();
  });

  it('MetricViz, charts, and fmtAgo handle 0..1 ratios, negative values, 1-point sparklines, invalid timestamps, and bare UTC', () => {
    // 1-point Sparkline renders a visible dot instead of empty zero-length path
    const { container: spk } = render(<Sparkline data={[0.42]} />);
    expect(spk.querySelector('circle')).not.toBeNull();

    // REDChart scales 0..0.15 ratio without squashing to [0, 1]
    const { container: red } = render(
      <REDChart
        buckets={['2026-10-18T00:00:00Z', '2026-10-18T00:01:00Z']}
        series={[{ points: [0.05, 0.15], color: 'red', label: 'cpu' }]}
        yFmt={(v) => v.toFixed(2)}
      />,
    );
    const yLabels = Array.from(red.querySelectorAll('text')).map((t) => t.textContent);
    expect(yLabels).toContain('0.15');
    expect(yLabels).not.toContain('1.00');

    // Heatmap tolerates invalid timestamp without throwing RangeError
    expect(() =>
      render(
        <MetricViz
          mode="heatmap"
          metricName="cpu"
          series={[{ key: 'host-a', points: [{ t: 'not-a-timestamp', v: 0.5 }] }]}
        />,
      ),
    ).not.toThrow();

    // LatencyScatter guards negative duration (no NaN cy) and single timestamp
    const { container: sc } = render(
      <LatencyScatter traces={[{ id: 't1', startTs: 1_700_000_000_000, durationMs: -5, errors: 0 }]} />,
    );
    const circle = sc.querySelector('circle');
    expect(circle).not.toBeNull();
    expect(circle?.getAttribute('cy')).not.toBe('NaN');

    // fmtAgo parses bare UTC timestamps via parseUTCTimestamp
    const now = Date.UTC(2026, 9, 18, 12, 5, 0);
    expect(fmtAgo('2026-10-18 12:00:00', now)).toBe('5m ago');
  });

  it('InfraTab omits stray slash separators when cluster/region/namespace/workload are missing', async () => {
    mocks.listInfraHosts.mockResolvedValue({
      hosts: [{
        kind: 'pod',
        host: 'prod/api-pod-1',
        pod_name: 'api-pod-1',
        cluster: '',
        region: '',
        namespace: 'prod',
        workload: '',
        node_name: 'node-1',
        group: null,
        cpu_pct: null,
        mem_pct: null,
        load: null,
        net_bytes_per_sec: null,
        status: 'good',
      }],
      total: 1,
      has_more: false,
    });
    Element.prototype.scrollIntoView = vi.fn();
    render(
      <MemoryRouter>
        <InfraTab timeRange={TIME_VAL} apiTimeRange={RANGE} onOpenService={vi.fn()} onOpenTrace={vi.fn()} />
      </MemoryRouter>,
    );
    await waitFor(() => expect(mocks.listInfraHosts).toHaveBeenCalled());
    fireEvent.keyDown(screen.getByRole('combobox', { name: 'Infrastructure view' }), { key: 'Enter' });
    fireEvent.click(await screen.findByRole('option', { name: 'Pods / workloads' }));
    expect(await screen.findByText('api-pod-1')).toBeTruthy();
    const cells = screen.getAllByRole('cell').map((c) => c.textContent?.trim());
    // Empty cluster/region renders "unreported" (not " / "), and namespace without workload renders "prod" (not "prod / ").
    expect(cells).toContain('unreported');
    expect(cells).toContain('prod');
    expect(cells.some((c) => c === '/' || c?.startsWith('/ ') || c?.endsWith(' /'))).toBe(false);
  });

  it('ObservabilityConsole renders an Observability h1 heading above the tabs and blocks Alerts without alerts:view (UI-028)', () => {
    mocks.perms = new Set(['search:execute']);
    render(
      <MemoryRouter initialEntries={['/observability/alerts']}>
        <Routes>
          <Route path="/observability/:tab" element={<ObservabilityConsole />} />
        </Routes>
      </MemoryRouter>,
    );
    const heading = screen.getByRole('heading', { level: 1, name: 'Observability' });
    expect(heading).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Alerts' })).toBeNull();
    expect(screen.getByText(/alerts:view/i)).toBeTruthy();
  });
});
