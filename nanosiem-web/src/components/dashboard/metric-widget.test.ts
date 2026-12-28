// SPDX-License-Identifier: AGPL-3.0-or-later

import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { MetricWidgetConfig } from '@/lib/api';

const apiMocks = vi.hoisted(() => ({
  getDashboard: vi.fn(),
  updateDashboard: vi.fn(),
  createDashboard: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  api: apiMocks,
}));

import { addMetricToDashboard } from './metric-widget';

const METRIC_CONFIG: MetricWidgetConfig = {
  metric_name: 'http.server.duration',
  agg: 'p95',
  group_by: 'service.name',
  filters: [],
  viz: 'timeseries',
  unit: 'ms',
};

beforeEach(() => {
  vi.clearAllMocks();
});

describe('addMetricToDashboard (NAN-6253)', () => {
  it('passes private visibility when creating a new dashboard', async () => {
    apiMocks.createDashboard.mockResolvedValue({ id: 'dash_metrics_1' });

    const id = await addMetricToDashboard({
      newDashboardName: 'Latency Overview',
      title: 'HTTP p95',
      metricConfig: METRIC_CONFIG,
    });

    expect(id).toBe('dash_metrics_1');
    expect(apiMocks.createDashboard).toHaveBeenCalledWith(
      expect.objectContaining({
        name: 'Latency Overview',
        visibility: 'private',
      }),
    );
  });

  it('preserves existing layout metadata and passes expected_updated_at when appending', async () => {
    const vars = [{ name: 'env', label: 'Env', type: 'textbox' as const, defaultValue: 'prod' }];
    apiMocks.getDashboard.mockResolvedValue({
      id: 'dash_1',
      name: 'Existing',
      updated_at: '2026-12-27T19:00:00Z',
      panels: [],
      layout: {
        columns: 12,
        rowHeight: 80,
        items: [{ i: 'p1', x: 0, y: 0, w: 6, h: 4 }],
        variables: vars,
        defaultTimeRange: { type: 'preset', preset: 'Last 24 hours' },
        autoRun: true,
      },
    });
    apiMocks.updateDashboard.mockResolvedValue({ id: 'dash_1' });

    await addMetricToDashboard({
      dashboardId: 'dash_1',
      title: 'HTTP p95',
      metricConfig: METRIC_CONFIG,
    });

    expect(apiMocks.updateDashboard).toHaveBeenCalledTimes(1);
    const [id, payload] = apiMocks.updateDashboard.mock.calls[0];
    expect(id).toBe('dash_1');
    expect(payload.expected_updated_at).toBe('2026-12-27T19:00:00Z');
    expect(payload.layout.variables).toEqual(vars);
    expect(payload.layout.defaultTimeRange).toEqual({ type: 'preset', preset: 'Last 24 hours' });
    expect(payload.layout.autoRun).toBe(true);
    expect(payload.layout.items).toHaveLength(2);
    expect(payload.panels[0].metricConfig).toEqual(METRIC_CONFIG);
  });
});
