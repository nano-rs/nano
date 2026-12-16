// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import type { LayoutItem, PanelConfig } from '@/lib/api/types';
import {
  CLICKHOUSE_DASHBOARD_CONCURRENCY,
  MAX_FAST_KPI_BATCH_SIZE,
  NANOSTORE_DASHBOARD_CONCURRENCY,
  dashboardConcurrencyLimit,
  isBatchEndpointUnsupported,
  isBatchPanelRateLimited,
  isFastKpiPanel,
  partitionFastKpiBatch,
  prioritizePanelsForLoad,
  runSlidingWindowPool,
} from './panel-loader';

function makePanel(
  id: string,
  overrides: Partial<PanelConfig> = {},
): PanelConfig {
  return {
    id,
    title: id,
    query: '* | stats count()',
    queryMode: 'piped',
    visualizationType: 'table',
    visualizationConfig: {},
    timeRangeMode: 'dashboard',
    drilldownEnabled: false,
    ...overrides,
  };
}

function makeLayout(id: string, x: number, y: number): LayoutItem {
  return { i: id, x, y, w: 4, h: 4 };
}

describe('dashboard panel-loader (Wave 3 Item #4)', () => {
  it('uses higher concurrency on nanostore and preserves 4 on clickhouse/unknown', () => {
    expect(dashboardConcurrencyLimit('nanostore')).toBe(NANOSTORE_DASHBOARD_CONCURRENCY);
    expect(dashboardConcurrencyLimit('nanostore')).toBeGreaterThanOrEqual(8);
    expect(dashboardConcurrencyLimit('clickhouse')).toBe(CLICKHOUSE_DASHBOARD_CONCURRENCY);
    expect(dashboardConcurrencyLimit('clickhouse')).toBe(4);
    expect(dashboardConcurrencyLimit(undefined)).toBe(4);
  });

  it('prioritizes fast KPI / single_value and obs_metric query_value cards ahead of charts/tables', () => {
    const panels = [
      makePanel('heavy_top', { visualizationType: 'table' }),
      makePanel('kpi_bottom_right', { visualizationType: 'single_value' }),
      makePanel('chart_mid', { visualizationType: 'line' }),
      makePanel('kpi_top_left', { visualizationType: 'single_value' }),
      makePanel('obs_kpi', {
        visualizationType: 'obs_metric',
        metricConfig: { metric_name: 'cpu.util', agg: 'avg', viz: 'query_value' },
      }),
      makePanel('obs_ts', {
        visualizationType: 'obs_metric',
        metricConfig: { metric_name: 'mem.util', agg: 'avg', viz: 'timeseries' },
      }),
    ];
    const layout = [
      makeLayout('heavy_top', 0, 0),
      makeLayout('kpi_top_left', 0, 1),
      makeLayout('obs_kpi', 4, 1),
      makeLayout('chart_mid', 0, 2),
      makeLayout('obs_ts', 6, 2),
      makeLayout('kpi_bottom_right', 8, 3),
    ];

    expect(isFastKpiPanel(panels[1])).toBe(true);
    expect(isFastKpiPanel(panels[4])).toBe(true);
    expect(isFastKpiPanel(panels[5])).toBe(false);

    const ordered = prioritizePanelsForLoad(panels, layout).map(p => p.id);
    expect(ordered).toEqual([
      'kpi_top_left',
      'obs_kpi',
      'kpi_bottom_right',
      'heavy_top',
      'chart_mid',
      'obs_ts',
    ]);
  });

  it('starts the next queued panel immediately without waiting for slow peers (sliding window, zero wave barrier)', async () => {
    const started: string[] = [];
    const resolvers = new Map<string, () => void>();
    let active = 0;
    let maxObserved = 0;

    const items = ['slow_0', 'fast_1', 'fast_2', 'queued_3', 'queued_4'];
    const runPromise = runSlidingWindowPool(items, 3, async (id) => {
      started.push(id);
      active += 1;
      maxObserved = Math.max(maxObserved, active);
      await new Promise<void>((resolve) => {
        resolvers.set(id, resolve);
      });
      active -= 1;
    });

    // Wait a microtask so initial 3 workers claim slow_0, fast_1, fast_2.
    await Promise.resolve();
    expect(started).toEqual(['slow_0', 'fast_1', 'fast_2']);
    expect(maxObserved).toBe(3);

    // Complete fast_1 while slow_0 is STILL in flight: queued_3 MUST start immediately!
    resolvers.get('fast_1')!();
    await Promise.resolve();
    await Promise.resolve();
    expect(started).toEqual(['slow_0', 'fast_1', 'fast_2', 'queued_3']);

    // Complete fast_2 while slow_0 is STILL in flight: queued_4 MUST start immediately!
    resolvers.get('fast_2')!();
    await Promise.resolve();
    await Promise.resolve();
    expect(started).toEqual(['slow_0', 'fast_1', 'fast_2', 'queued_3', 'queued_4']);
    expect(maxObserved).toBe(3);

    // Release remaining panels and confirm completion.
    resolvers.get('queued_3')!();
    resolvers.get('queued_4')!();
    resolvers.get('slow_0')!();
    await runPromise;
    expect(active).toBe(0);
  });

  it('stops claiming queued panels when shouldCancel becomes true', async () => {
    let cancelled = false;
    const ran: string[] = [];
    await runSlidingWindowPool(
      ['a', 'b', 'c', 'd'],
      1,
      async (item) => {
        ran.push(item);
        if (item === 'b') cancelled = true;
      },
      () => cancelled,
    );
    expect(ran).toEqual(['a', 'b']);
  });

  it('batches >=2 co-windowed piped single_value KPI panels only on nanostore', () => {
    const panels = [
      makePanel('kpi1', { visualizationType: 'single_value' }),
      makePanel('kpi2', { visualizationType: 'single_value' }),
      makePanel('kpi_sql', { visualizationType: 'single_value', queryMode: 'sql' }),
      makePanel('kpi_custom', {
        visualizationType: 'single_value',
        timeRangeMode: 'custom',
        customTimeRange: { start: '2026-01-01T00:00:00Z', end: '2026-01-02T00:00:00Z' },
      }),
      makePanel('chart1', { visualizationType: 'bar' }),
    ];

    // ClickHouse never batches.
    const ch = partitionFastKpiBatch(panels, 'clickhouse');
    expect(ch.batchPanels).toEqual([]);
    expect(ch.streamPanels.map(p => p.id)).toEqual(panels.map(p => p.id));

    // Nanostore extracts the 2 eligible piped co-windowed KPI cards.
    const ns = partitionFastKpiBatch(panels, 'nanostore');
    expect(ns.batchPanels.map(p => p.id)).toEqual(['kpi1', 'kpi2']);
    expect(ns.streamPanels.map(p => p.id)).toEqual(['kpi_sql', 'kpi_custom', 'chart1']);

    // Single KPI card skips batch wrapper.
    const single = partitionFastKpiBatch([panels[0], panels[4]], 'nanostore');
    expect(single.batchPanels).toEqual([]);
    expect(single.streamPanels.map(p => p.id)).toEqual(['kpi1', 'chart1']);

    // Respects MAX_FAST_KPI_BATCH_SIZE cap.
    const manyKpis = Array.from({ length: MAX_FAST_KPI_BATCH_SIZE + 3 }, (_, i) =>
      makePanel(`kpi_${i}`, { visualizationType: 'single_value' }),
    );
    const capped = partitionFastKpiBatch(manyKpis, 'nanostore');
    expect(capped.batchPanels.length).toBe(MAX_FAST_KPI_BATCH_SIZE);
    expect(capped.streamPanels.length).toBe(3);
  });

  it('detects unsupported batch endpoint statuses for rolling-upgrade fallback', () => {
    expect(isBatchEndpointUnsupported({ status: 404 })).toBe(true);
    expect(isBatchEndpointUnsupported({ status: 405 })).toBe(true);
    expect(isBatchEndpointUnsupported({ status: 501 })).toBe(true);
    expect(isBatchEndpointUnsupported({ code: 'NOT_FOUND' })).toBe(true);
    expect(isBatchEndpointUnsupported({ status: 400 })).toBe(false);
    expect(isBatchEndpointUnsupported({ status: 403 })).toBe(false);
    expect(isBatchEndpointUnsupported({ status: 500 })).toBe(false);
    expect(isBatchEndpointUnsupported(null)).toBe(false);
  });

  it('detects per-panel 429 / rate-limiting errors inside HTTP 200 batch responses (P2-15)', () => {
    expect(isBatchPanelRateLimited({ status: 429, code: 'TOO_MANY_REQUESTS' })).toBe(true);
    expect(isBatchPanelRateLimited({ status: 429, code: 'other' })).toBe(true);
    expect(isBatchPanelRateLimited({ status: 503, code: 'RATE_LIMITED' })).toBe(true);
    expect(isBatchPanelRateLimited({ status: 503, code: 'ADMISSION_DENIED' })).toBe(true);
    expect(isBatchPanelRateLimited({ status: 400, code: 'BAD_REQUEST' })).toBe(false);
    expect(isBatchPanelRateLimited({ status: 403, code: 'FORBIDDEN' })).toBe(false);
    expect(isBatchPanelRateLimited(undefined)).toBe(false);
    expect(isBatchPanelRateLimited(null)).toBe(false);
  });
});
