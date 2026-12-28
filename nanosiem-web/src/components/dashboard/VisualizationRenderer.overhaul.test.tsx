// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import {
  VisualizationRenderer,
  buildDrilldownPayload,
  formatAxisTick,
  formatTooltipLabel,
  parseTimeMs,
  pivotSplitByData,
  resolveThresholdColor,
} from './VisualizationRenderer';
import { ObsMetricWidget } from './ObsMetricWidget';
import { RankedBarChart } from '@/components/search/RankedBarChart';

const captured = vi.hoisted(() => ({
  pieProps: null as Record<string, unknown> | null,
  cellProps: [] as Array<Record<string, unknown>>,
  areaProps: [] as Array<Record<string, unknown>>,
  legendRendered: false,
  redChartProps: null as { series: Array<{ points: Array<number | null>; label: string }>; buckets: Array<number | string> } | null,
}));

vi.mock('recharts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('recharts')>();
  return {
    ...actual,
    ResponsiveContainer: ({ children }: { children: React.ReactNode }) => (
      <div style={{ width: 600, height: 300 }}>{children}</div>
    ),
    PieChart: ({ children }: { children: React.ReactNode }) => <svg data-testid="pie-chart">{children}</svg>,
    Pie: (props: Record<string, unknown> & { children?: React.ReactNode; onClick?: (d: unknown, idx: number) => void; data?: Array<Record<string, unknown>> }) => {
      captured.pieProps = props;
      return (
        <g data-testid="pie-slices">
          {(props.data ?? []).map((entry, idx) => (
            <button
              key={idx}
              type="button"
              data-testid={`pie-slice-${idx}`}
              onClick={() => props.onClick?.(entry, idx)}
            >
              {String(entry.__pieName ?? '')}
            </button>
          ))}
          {props.children}
        </g>
      );
    },
    Cell: (props: Record<string, unknown>) => {
      captured.cellProps.push(props);
      return null;
    },
    AreaChart: ({ children }: { children: React.ReactNode }) => <div data-testid="area-chart">{children}</div>,
    Area: (props: Record<string, unknown>) => {
      captured.areaProps.push(props);
      return <div data-testid={`area-series-${String(props.dataKey)}`} data-stack-id={String(props.stackId ?? '')} />;
    },
    XAxis: () => null,
    YAxis: () => null,
    Tooltip: () => null,
    Legend: () => {
      captured.legendRendered = true;
      return <div data-testid="chart-legend" />;
    },
  };
});

vi.mock('@/components/observability/charts', () => ({
  REDChart: (props: { series: Array<{ points: Array<number | null>; label: string }>; buckets: Array<number | string> }) => {
    captured.redChartProps = props;
    return <div data-testid="mock-red-chart" />;
  },
}));

beforeEach(() => {
  captured.pieProps = null;
  captured.cellProps = [];
  captured.areaProps = [];
  captured.legendRendered = false;
  captured.redChartProps = null;
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('VisualizationRenderer time parsing, densification, and formatters', () => {
  it('parses ClickHouse naive UTC strings without local-TZ shift, plus epoch ms/s, while ignoring ports', () => {
    expect(parseTimeMs('2026-11-18 06:00:00')).toBe(Date.UTC(2026, 10, 18, 6, 0, 0));
    expect(parseTimeMs('2026-11-18T06:00:00Z')).toBe(Date.UTC(2026, 10, 18, 6, 0, 0));
    expect(parseTimeMs(1798329600000)).toBe(1798329600000);
    expect(parseTimeMs('1798329600000')).toBe(1798329600000);
    expect(parseTimeMs(1798329600)).toBe(1798329600000);
    expect(parseTimeMs(443)).toBeNull();
    expect(parseTimeMs(80)).toBeNull();
  });

  it('keeps consistent numeric epoch-ms keys when densifying missing time buckets', () => {
    const t0 = Date.UTC(2026, 11, 27, 0, 0, 0);
    const t1 = t0 + 3_600_000;
    const t3 = t0 + 3 * 3_600_000;
    const res = pivotSplitByData(
      [
        { time_bucket: t0, count: 5 },
        { time_bucket: t1, count: 10 },
        { time_bucket: t3, count: 15 },
      ],
      ['time_bucket', 'count'],
    );

    expect(res.data).toHaveLength(4);
    // Every bucket key must stay a number (never mixed with ISO strings).
    for (const row of res.data) {
      expect(typeof row.time_bucket).toBe('number');
    }
    expect(res.data[2].time_bucket).toBe(t0 + 2 * 3_600_000);
    expect(res.data[2].count).toBe(0);
  });

  it('formats 13-digit epoch-ms axis ticks and tooltip labels in UTC and truncates long categorical ticks', () => {
    const ts = Date.UTC(2026, 11, 27, 14, 30, 0);
    expect(formatAxisTick(ts, { isTimeSeries: true, spanMs: 3_600_000 })).toBe('12/27 14:30');
    expect(formatAxisTick(ts, { isTimeSeries: true, spanMs: 86_400_000 })).toBe('2026-12-27');
    expect(formatTooltipLabel(ts, { isTimeSeries: true })).toBe('2026-12-27 14:30:00 UTC');

    const longHost = 'very-long-kubernetes-workload-hostname.corp.internal';
    const truncated = formatAxisTick(longHost, { isTimeSeries: false, maxLength: 20 });
    expect(truncated.length).toBeLessThanOrEqual(20);
    expect(truncated.endsWith('…')).toBe(true);
    expect(formatTooltipLabel(longHost, { isTimeSeries: false })).toBe(longHost);
  });

  it('caps client-pivoted split-by series at TOP_N = 10 + Other and preserves splitField for drilldown', () => {
    const rows: Record<string, unknown>[] = [];
    for (let i = 1; i <= 14; i++) {
      rows.push({
        time_bucket: '2026-12-27T00:00:00Z',
        severity: `sev_${String(i).padStart(2, '0')}`,
        count: i * 10,
      });
    }
    const pivoted = pivotSplitByData(rows, ['time_bucket', 'severity', 'count']);
    expect(pivoted.splitSeries).toBe(true);
    expect(pivoted.splitField).toBe('severity');
    expect(pivoted.valueKeys).toHaveLength(11);
    expect(pivoted.valueKeys[10]).toBe('Other');
    // Top 10 are sev_14..sev_05; Other sums sev_01..sev_04 = 10+20+30+40 = 100.
    expect(pivoted.data[0].Other).toBe(100);

    // Drilldown on a specific split series includes the clicked series filter.
    const payload = buildDrilldownPayload(pivoted.data[0], {
      valueKeys: pivoted.valueKeys,
      timeKey: pivoted.timeKey,
      isTimeSeries: pivoted.isTimeSeries,
      spanMs: 3_600_000,
      splitField: pivoted.splitField,
      clickedSeriesKey: 'sev_14',
    });
    expect(payload?.filters).toEqual([{ field: 'severity', value: 'sev_14' }]);
    expect(payload?.anchorStart).toBe('2026-12-27T00:00:00.000Z');

    // Clicking synthetic "Other" does NOT emit severity="Other".
    expect(pivoted.syntheticOtherKey).toBe('Other');
    const otherPayload = buildDrilldownPayload(pivoted.data[0], {
      valueKeys: pivoted.valueKeys,
      timeKey: pivoted.timeKey,
      isTimeSeries: pivoted.isTimeSeries,
      spanMs: 3_600_000,
      splitField: pivoted.splitField,
      clickedSeriesKey: 'Other',
      syntheticOtherKey: pivoted.syntheticOtherKey,
    });
    expect(otherPayload?.filters).toEqual([]);
  });

  it('allows legitimate OCSF "Other" split-by series to drill down and infers single-bucket split spanMs', () => {
    const rows = [
      { time_bucket: '2026-12-27T10:00:00Z', activity_name: 'Logon', count: 20 },
      { time_bucket: '2026-12-27T10:00:00Z', activity_name: 'Other', count: 5 },
    ];
    const pivoted = pivotSplitByData(rows, ['time_bucket', 'activity_name', 'count']);
    expect(pivoted.syntheticOtherKey).toBeUndefined();
    // Single-bucket multi-row split-by infers 1h spanMs from the unique hourly timestamp.
    expect(pivoted.spanMs).toBe(3_600_000);

    const payload = buildDrilldownPayload(pivoted.data[0], {
      valueKeys: pivoted.valueKeys,
      timeKey: pivoted.timeKey,
      isTimeSeries: pivoted.isTimeSeries,
      spanMs: pivoted.spanMs,
      splitField: pivoted.splitField,
      clickedSeriesKey: 'Other',
      syntheticOtherKey: pivoted.syntheticOtherKey,
    });
    expect(payload?.filters).toEqual([{ field: 'activity_name', value: 'Other' }]);
    expect(payload?.anchorStart).toBe('2026-12-27T10:00:00.000Z');
    expect(payload?.anchorEnd).toBe('2026-12-27T11:00:00.000Z');
  });

  it('skips prefixed non-numeric measures and stringified JSON array strings in buildDrilldownPayload', () => {
    const payload = buildDrilldownPayload(
      {
        'user.name': 'alice',
        values_src_ip: '10.0.0.1, 10.0.0.2',
        list_hosts: 'web-1, web-2',
        first_ip: '10.0.0.1',
        latest_host: 'web-2',
        tags_json: '["10.0.0.1","10.0.0.2"]',
        count: 14,
      },
      {
        valueKeys: ['count'],
        isTimeSeries: false,
      },
    );
    expect(payload).toEqual({
      filters: [{ field: 'user.name', value: 'alice' }],
      anchorStart: undefined,
      anchorEnd: undefined,
    });
  });

  it('passes stackId="1" on AreaVisualization when stacked is enabled', () => {
    render(
      <VisualizationRenderer
        type="area"
        config={{ stacked: true }}
        data={[
          { time_bucket: '2026-12-27T00:00:00Z', action: 'allow', count: 5 },
          { time_bucket: '2026-12-27T00:00:00Z', action: 'block', count: 2 },
        ]}
        columnOrder={['time_bucket', 'action', 'count']}
      />,
    );
    expect(screen.getByTestId('area-series-allow').getAttribute('data-stack-id')).toBe('1');
    expect(screen.getByTestId('area-series-block').getAttribute('data-stack-id')).toBe('1');
  });
});

describe('TableVisualization formatting, union columns, pagination clamp, and drilldowns', () => {
  it('formats scalar arrays, time columns, booleans, union columns, and strips internal columns', () => {
    const ts = Date.UTC(2026, 11, 27, 10, 15, 0);
    render(
      <VisualizationRenderer
        type="table"
        config={{}}
        data={[
          {
            'user.name': 'alice',
            ips: ['10.0.0.1', '10.0.0.2'],
            last_seen: ts,
            is_admin: true,
            _time_bucket_ms: ts,
            _timechart: { span_seconds: 300 },
          },
          {
            'user.name': 'bob',
            ips: ['10.0.0.3'],
            last_seen: ts,
            is_admin: false,
            sparse_col: 'appeared-on-row-2',
          },
        ]}
      />,
    );

    const headers = screen.getAllByRole('columnheader').map((h) => h.textContent);
    expect(headers).toContain('sparse_col');
    expect(headers).not.toContain('_time_bucket_ms');
    expect(headers).not.toContain('_timechart');

    expect(screen.getByText('10.0.0.1, 10.0.0.2')).toBeTruthy();
    expect(screen.getAllByText('2026-12-27 10:15:00 UTC')).toHaveLength(2);
    expect(screen.getByText('true')).toBeTruthy();
    expect(screen.getByText('false')).toBeTruthy();
    expect(screen.getByText('appeared-on-row-2')).toBeTruthy();
  });

  it('clamps pagination when data shrinks so it never displays out-of-bounds page ranges', () => {
    const bigData = Array.from({ length: 25 }, (_, i) => ({ host: `h-${i}`, count: i + 1 }));
    const { rerender } = render(
      <VisualizationRenderer type="table" config={{ pageSize: 10 }} data={bigData} />,
    );

    // Advance to page 3 (items 21-25).
    const buttons = screen.getAllByRole('button');
    fireEvent.click(buttons[1]);
    fireEvent.click(buttons[1]);
    expect(screen.getByText('Showing 21-25 of 25')).toBeTruthy();

    // Shrink dataset to 3 rows: pagination must clamp back to page 1 cleanly.
    const smallData = Array.from({ length: 3 }, (_, i) => ({ host: `small-${i}`, count: i + 1 }));
    rerender(<VisualizationRenderer type="table" config={{ pageSize: 10 }} data={smallData} />);
    expect(screen.getByText('small-0')).toBeTruthy();
    expect(screen.queryByText(/Showing 21-/)).toBeNull();
  });

  it('ignores row clicks during text drag selection, skips array columns, and anchors (time_bucket, count) tables', () => {
    const onDrilldown = vi.fn();
    const { rerender } = render(
      <VisualizationRenderer
        type="table"
        config={{}}
        data={[
          { 'user.name': 'alice', ips: ['10.0.0.1', '10.0.0.2'], count: 5 },
        ]}
        columnOrder={['user.name', 'ips', 'count']}
        onDrilldown={onDrilldown}
      />,
    );

    // Simulate active text selection -> click must be ignored.
    const getSelSpy = vi.spyOn(window, 'getSelection').mockReturnValue({
      toString: () => 'alice',
    } as Selection);
    fireEvent.click(screen.getByText('alice'));
    expect(onDrilldown).not.toHaveBeenCalled();

    // Clear selection -> click drills down with user.name only (NOT the `ips` array!).
    getSelSpy.mockReturnValue({ toString: () => '' } as Selection);
    fireEvent.click(screen.getByText('alice'));
    expect(onDrilldown).toHaveBeenCalledWith({
      filters: [{ field: 'user.name', value: 'alice' }],
      anchorStart: undefined,
      anchorEnd: undefined,
    });
    getSelSpy.mockRestore();

    // (time_bucket, count) table drills down into the bucket window instead of no-oping.
    onDrilldown.mockClear();
    rerender(
      <VisualizationRenderer
        type="table"
        config={{}}
        data={[
          { time_bucket: Date.UTC(2026, 11, 27, 10, 0, 0), count: 42 },
          { time_bucket: Date.UTC(2026, 11, 27, 11, 0, 0), count: 18 },
        ]}
        columnOrder={['time_bucket', 'count']}
        onDrilldown={onDrilldown}
      />,
    );
    fireEvent.click(screen.getByText('2026-12-27 10:00:00 UTC'));
    expect(onDrilldown).toHaveBeenCalledWith({
      filters: [],
      anchorStart: '2026-12-27T10:00:00.000Z',
      anchorEnd: '2026-12-27T11:00:00.000Z',
    });
  });

  it('does NOT anchor inferred micro-windows on raw event tables or grouped stats tables with latest_time', () => {
    const onDrilldown = vi.fn();
    const { rerender } = render(
      <VisualizationRenderer
        type="table"
        config={{}}
        data={[
          {
            timestamp: '2026-12-27T10:00:00Z',
            'user.name': 'alice',
            'src_endpoint.ip': '10.0.0.1',
          },
          {
            timestamp: '2026-12-27T10:00:02Z',
            'user.name': 'bob',
            'src_endpoint.ip': '10.0.0.2',
          },
        ]}
        columnOrder={['timestamp', 'user.name', 'src_endpoint.ip']}
        onDrilldown={onDrilldown}
      />,
    );

    fireEvent.click(screen.getByText('alice'));
    expect(onDrilldown).toHaveBeenCalledWith({
      filters: [
        { field: 'user.name', value: 'alice' },
        { field: 'src_endpoint.ip', value: '10.0.0.1' },
      ],
      anchorStart: undefined,
      anchorEnd: undefined,
    });

    // Grouped stats table with `max(timestamp) as latest_time`: keep dashboard window, no micro-anchor.
    onDrilldown.mockClear();
    rerender(
      <VisualizationRenderer
        type="table"
        config={{}}
        data={[
          { 'user.name': 'alice', count: 12, latest_time: Date.UTC(2026, 11, 27, 10, 0, 0) },
          { 'user.name': 'bob', count: 7, latest_time: Date.UTC(2026, 11, 27, 10, 0, 5) },
        ]}
        columnOrder={['user.name', 'count', 'latest_time']}
        onDrilldown={onDrilldown}
      />,
    );

    fireEvent.click(screen.getByText('alice'));
    expect(onDrilldown).toHaveBeenCalledWith({
      filters: [{ field: 'user.name', value: 'alice' }],
      anchorStart: undefined,
      anchorEnd: undefined,
    });
  });
});

describe('SingleValueVisualization formatting, thresholds, and trend colors', () => {
  it('renders epoch-ms timestamps as UTC strings (never 1.8T) and objects as JSON (never [object Object])', () => {
    const ts = Date.UTC(2026, 11, 27, 12, 0, 0);
    const { rerender } = render(
      <VisualizationRenderer
        type="single_value"
        config={{}}
        data={[{ last_seen: ts }]}
        columnOrder={['last_seen']}
      />,
    );
    expect(screen.getByTestId('viz-single-value').textContent).toBe('2026-12-27 12:00:00 UTC');

    rerender(
      <VisualizationRenderer
        type="single_value"
        config={{}}
        data={[{ payload: { a: 1 } }]}
      />,
    );
    expect(screen.getByTestId('viz-single-value').textContent).toBe('{"a":1}');
    expect(screen.getByTestId('viz-single-value').textContent).not.toContain('[object Object]');
  });

  it('resolves threshold colors safely without dynamic Tailwind classes or hex in className', () => {
    expect(resolveThresholdColor('red')).toEqual({ className: 'text-destructive' });
    expect(resolveThresholdColor('TEXT-RED-500')).toEqual({ className: 'text-destructive' });
    expect(resolveThresholdColor('warning')).toEqual({ className: 'text-warning' });
    expect(resolveThresholdColor('#ff00aa')).toEqual({ className: '', style: { color: '#ff00aa' } });
    expect(resolveThresholdColor('invalid-color; injection')).toEqual({ className: 'text-foreground' });

    render(
      <VisualizationRenderer
        type="single_value"
        config={{
          thresholds: [
            { value: 100, color: 'red' },
            { value: 50, color: '#aa1122' },
          ],
        }}
        data={[{ count: 75 }]}
      />,
    );
    const el = screen.getByTestId('viz-single-value');
    expect(el.className).not.toContain('#aa1122');
    expect(el.style.color).toBe('rgb(170, 17, 34)');
  });

  it('uses neutral trend color by default and respects trendColorMode', () => {
    const { rerender, container } = render(
      <VisualizationRenderer
        type="single_value"
        config={{ showTrend: true }}
        data={[
          { _time: Date.UTC(2026, 11, 27, 10, 0), count: 10 },
          { _time: Date.UTC(2026, 11, 27, 11, 0), count: 20 },
        ]}
        columnOrder={['_time', 'count']}
      />,
    );
    const trendEl = within(container).getByText('100.0%').parentElement!;
    expect(trendEl.className).toContain('text-muted-foreground');
    expect(trendEl.className).not.toContain('text-success');

    rerender(
      <VisualizationRenderer
        type="single_value"
        config={{ showTrend: true, trendColorMode: 'negative_up' }}
        data={[
          { _time: Date.UTC(2026, 11, 27, 10, 0), count: 10 },
          { _time: Date.UTC(2026, 11, 27, 11, 0), count: 20 },
        ]}
        columnOrder={['_time', 'count']}
      />,
    );
    expect(within(container).getByText('100.0%').parentElement!.className).toContain('text-destructive');
  });
});

describe('PieVisualization donut config, legend, and >10 Other rollup', () => {
  it('honors config.donut=false, renders Legend when showLabels is off, and rolls up >10 slices into Other', () => {
    const onDrilldown = vi.fn();
    const manySlices = Array.from({ length: 13 }, (_, i) => ({
      country: `C${i + 1}`,
      count: (i + 1) * 10,
    }));

    const { rerender } = render(
      <VisualizationRenderer
        type="pie"
        config={{ donut: false, showLabels: false }}
        data={manySlices}
        columnOrder={['country', 'count']}
        onDrilldown={onDrilldown}
      />,
    );

    expect(captured.pieProps?.innerRadius).toBe(0);
    expect(captured.legendRendered).toBe(true);
    // 10 top slices + 1 "Other" slice = 11 total.
    expect(screen.getAllByRole('button')).toHaveLength(11);
    expect(screen.getByTestId('pie-slice-10').textContent).toBe('Other');

    // Clicking "Other" must NOT fire a bogus country="Other" drilldown.
    fireEvent.click(screen.getByTestId('pie-slice-10'));
    expect(onDrilldown).not.toHaveBeenCalled();

    // Clicking a real slice DOES fire drilldown.
    fireEvent.click(screen.getByTestId('pie-slice-0'));
    expect(onDrilldown).toHaveBeenCalledWith({
      filters: [{ field: 'country', value: 'C13' }],
      anchorStart: undefined,
      anchorEnd: undefined,
    });

    // Default donut mode sets innerRadius='60%'.
    rerender(
      <VisualizationRenderer
        type="pie"
        config={{}}
        data={manySlices.slice(0, 3)}
        columnOrder={['country', 'count']}
      />,
    );
    expect(captured.pieProps?.innerRadius).toBe('60%');
  });

  it('uses "Other (remaining)" without duplicate legend when top-10 already contains a real "Other" slice and sets cursor per slice', () => {
    const onDrilldown = vi.fn();
    const rows = [
      { activity_name: 'Other', count: 500 },
      ...Array.from({ length: 11 }, (_, i) => ({
        activity_name: `Act${i + 1}`,
        count: (i + 1) * 10,
      })),
    ];

    render(
      <VisualizationRenderer
        type="pie"
        config={{ showLabels: false }}
        data={rows}
        columnOrder={['activity_name', 'count']}
        onDrilldown={onDrilldown}
      />,
    );

    expect(screen.getByTestId('pie-slice-0').textContent).toBe('Other');
    expect(screen.getByTestId('pie-slice-10').textContent).toBe('Other (remaining)');
    // Real top-10 "Other" slice gets pointer cursor and drills down; synthetic rollup gets default cursor and no-ops.
    expect(captured.cellProps[0]?.cursor).toBe('pointer');
    expect(captured.cellProps[10]?.cursor).toBe('default');

    fireEvent.click(screen.getByTestId('pie-slice-0'));
    expect(onDrilldown).toHaveBeenCalledWith({
      filters: [{ field: 'activity_name', value: 'Other' }],
      anchorStart: undefined,
      anchorEnd: undefined,
    });

    onDrilldown.mockClear();
    fireEvent.click(screen.getByTestId('pie-slice-10'));
    expect(onDrilldown).not.toHaveBeenCalled();
  });
});

describe('RankedBarChart dashboard embedding, drilldown, rare detection, and config forwarding', () => {
  it('embeds collapsed by default in dashboard panels, forwards query/config, and fires drilldown on bar click', () => {
    const onDrilldown = vi.fn();
    render(
      <VisualizationRenderer
        type="ranked_bar"
        config={{ showPercent: false, orientation: 'horizontal' }}
        query="class_uid=3002 | rare user.name"
        data={[
          { 'user.name': 'svc-backup', count: 2 },
          { 'user.name': 'admin', count: 50 },
        ]}
        onDrilldown={onDrilldown}
      />,
    );

    // Rare detected from forwarded query.
    expect(screen.getByText('Rare')).toBeTruthy();
    expect(screen.getByText('Low-freq signal')).toBeTruthy();
    // Table is collapsed by default when embedded in dashboard panels.
    expect(screen.queryByRole('table')).toBeNull();
    // showPercent=false hides % readouts.
    expect(screen.queryByText(/%/)).toBeNull();
    // Labels are left-aligned.
    const labelEl = screen.getByText('svc-backup');
    expect(labelEl.className).toContain('text-left');

    // Clicking the bar itself fires drilldown.
    fireEvent.click(screen.getByTestId('ranked-bar-item-0'));
    expect(onDrilldown).toHaveBeenCalledWith({
      filters: [{ field: 'user.name', value: 'svc-backup' }],
    });
  });

  it('supports vertical orientation in RankedBarChart', () => {
    const onDrilldown = vi.fn();
    render(
      <RankedBarChart
        results={[
          { id: '0', timestamp: new Date(), source: 's', fields: { 'src_endpoint.ip': '10.0.0.1', count: 10 } },
        ]}
        orientation="vertical"
        defaultTableOpen={false}
        onDrilldown={onDrilldown}
      />,
    );
    fireEvent.click(screen.getByTestId('ranked-bar-item-0'));
    expect(onDrilldown).toHaveBeenCalledWith({ 'src_endpoint.ip': '10.0.0.1' });
  });
});

describe('ObsMetricWidget null gaps, query_value non-empty series, and toplist partial bucket', () => {
  it('preserves null gaps in REDChart instead of filling missing buckets with 0', () => {
    render(
      <ObsMetricWidget
        config={{ metric_name: 'cpu.usage', agg: 'avg', viz: 'timeseries' }}
        data={[
          {
            key: 'api',
            points: [
              { t: '2026-12-27T00:00:00Z', v: 42 },
              { t: '2026-12-27T00:02:00Z', v: 55 },
            ],
          },
          {
            key: 'worker',
            points: [
              { t: '2026-12-27T00:00:00Z', v: 10 },
              { t: '2026-12-27T00:01:00Z', v: 20 },
              { t: '2026-12-27T00:02:00Z', v: 30 },
            ],
          },
        ]}
      />,
    );
    expect(captured.redChartProps?.series[0].points).toEqual([42, null, 55]);
    expect(captured.redChartProps?.series[1].points).toEqual([10, 20, 30]);
  });

  it('picks the first non-empty series for query_value', () => {
    render(
      <ObsMetricWidget
        config={{ metric_name: 'http.latency', agg: 'avg', viz: 'query_value', unit: 'ms' }}
        data={[
          { key: 'empty-svc', points: [] },
          {
            key: 'live-svc',
            points: [
              { t: '2026-12-27T00:00:00Z', v: 12 },
              { t: '2026-12-27T00:01:00Z', v: 88 },
            ],
          },
        ]}
      />,
    );
    expect(screen.getByText('88 ms')).toBeTruthy();
  });

  it('avoids zeroing active series in toplist when the newest bucket is open/partial', () => {
    render(
      <ObsMetricWidget
        config={{ metric_name: 'req.rate', agg: 'sum', viz: 'toplist' }}
        data={[
          {
            key: 'svc-a',
            points: [
              { t: '2026-12-27T00:00:00Z', v: 500 },
            ],
          },
          {
            key: 'svc-b',
            points: [
              { t: '2026-12-27T00:00:00Z', v: 300 },
            ],
          },
          {
            key: 'svc-c',
            points: [
              { t: '2026-12-27T00:00:00Z', v: 100 },
              // Only svc-c has flushed into the open 00:01 bucket so far:
              { t: '2026-12-27T00:01:00Z', v: 15 },
            ],
          },
        ]}
      />,
    );
    // Must fall back to the completed 00:00 bucket rather than zeroing svc-a and svc-b!
    expect(screen.getByText('500')).toBeTruthy();
    expect(screen.getByText('300')).toBeTruthy();
    expect(screen.getByText('100')).toBeTruthy();
  });

  it('renders missing toplist series as "–" sorted last with 0% bar and scales sub-unit values to 100%', () => {
    const { container } = render(
      <ObsMetricWidget
        config={{ metric_name: 'error.rate', agg: 'avg', viz: 'toplist' }}
        data={[
          {
            key: 'quiet-svc',
            points: [{ t: '2026-12-27T00:00:00Z', v: 0.02 }],
          },
          {
            key: 'low-svc',
            points: [
              { t: '2026-12-27T00:00:00Z', v: 0.005 },
              { t: '2026-12-27T00:01:00Z', v: 0.01 },
            ],
          },
          {
            key: 'top-svc',
            points: [
              { t: '2026-12-27T00:00:00Z', v: 0.01 },
              { t: '2026-12-27T00:01:00Z', v: 0.05 },
            ],
          },
        ]}
      />,
    );

    // Bucket 00:01 has 2/3 series; bucket 00:00 had 3/3 -> falls back to 00:00.
    // Test explicit single-bucket missing series + sub-unit scaling on a fresh render:
    expect(container.textContent).toContain('0.02');
    cleanup();

    const { container: c2 } = render(
      <ObsMetricWidget
        config={{ metric_name: 'error.rate', agg: 'avg', viz: 'toplist' }}
        data={[
          {
            key: 'missing-svc',
            points: [{ t: '2026-12-27T00:00:00Z', v: 0.02 }],
          },
          {
            key: 'small-svc',
            points: [{ t: '2026-12-27T00:01:00Z', v: 0.01 }],
          },
          {
            key: 'top-svc',
            points: [{ t: '2026-12-27T00:01:00Z', v: 0.05 }],
          },
        ]}
      />,
    );

    // 00:01 has 2 series vs 00:00 with 1 series -> targetBucket is 00:01.
    // Order: top-svc (0.05, 100%), small-svc (0.01, 20%), missing-svc ('–', 0%).
    const rows = Array.from(c2.firstElementChild!.children);
    expect(rows).toHaveLength(3);
    expect(rows[0].textContent).toContain('top-svc');
    expect(rows[0].textContent).toContain('0.05');
    expect((rows[0].querySelector('[style*="width"]') as HTMLElement).style.width).toBe('100%');
    expect(rows[1].textContent).toContain('small-svc');
    expect((rows[1].querySelector('[style*="width"]') as HTMLElement).style.width).toBe('20%');
    expect(rows[2].textContent).toContain('missing-svc');
    expect(rows[2].textContent).toContain('–');
    expect((rows[2].querySelector('[style*="width"]') as HTMLElement).style.width).toBe('0%');
  });
});
