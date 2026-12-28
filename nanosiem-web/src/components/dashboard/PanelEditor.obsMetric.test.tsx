// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { MetricWidgetConfig, PanelConfig } from '@/lib/api';

vi.mock('@/hooks/use-capabilities', () => ({ useCapabilities: () => ({ capabilities: {} }) }));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ hasPermission: () => true }) }));
vi.mock('@/enterprise/hooks/use-melod-job', () => ({ useMelodJob: () => ({ start: vi.fn() }) }));
vi.mock('@/components/editor', () => ({ QueryEditor: () => null }));
vi.mock('@/components/search/DatasetSelector', () => ({ DatasetSelector: () => null }));
vi.mock('./QueryTestModal', () => ({ QueryTestModal: () => null }));
vi.mock('@/hooks/useSchemaFieldMap', () => ({ useSchemaFieldMap: () => ({ isOcsf: true }) }));

import { PanelEditor } from './PanelEditor';

afterEach(cleanup);

const METRIC_CONFIG: MetricWidgetConfig = {
  metric_name: 'system.cpu.utilization',
  agg: 'avg',
  group_by: 'host.name',
  filters: [{ key: 'env', value: 'prod' }],
  viz: 'timeseries',
  unit: '%',
};

const OBS_METRIC_PANEL: PanelConfig = {
  id: 'panel-metric-1',
  title: 'CPU Utilization',
  query: '',
  queryMode: 'piped',
  visualizationType: 'obs_metric',
  visualizationConfig: { unit: '%' },
  timeRangeMode: 'dashboard',
  drilldownEnabled: false,
  metricConfig: METRIC_CONFIG,
};

describe('PanelEditor obs_metric handling (NAN-6253)', () => {
  it('allows saving an obs_metric panel with empty query and preserves metricConfig', () => {
    const onSave = vi.fn();
    render(<PanelEditor panel={OBS_METRIC_PANEL} onSave={onSave} onCancel={vi.fn()} />);

    const titleInput = screen.getByPlaceholderText('Enter panel title');
    const saveButton = screen.getByRole('button', { name: 'Update panel' }) as HTMLButtonElement;

    expect(saveButton.disabled).toBe(false);

    fireEvent.change(titleInput, { target: { value: 'Prod CPU Utilization' } });
    fireEvent.click(saveButton);

    expect(onSave).toHaveBeenCalledTimes(1);
    expect(onSave).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 'panel-metric-1',
        title: 'Prod CPU Utilization',
        query: '',
        visualizationType: 'obs_metric',
        metricConfig: METRIC_CONFIG,
      }),
    );
  });

  it('still requires a non-empty title for obs_metric panels', () => {
    render(<PanelEditor panel={OBS_METRIC_PANEL} onSave={vi.fn()} onCancel={vi.fn()} />);

    fireEvent.change(screen.getByPlaceholderText('Enter panel title'), { target: { value: '   ' } });
    const saveButton = screen.getByRole('button', { name: 'Update panel' }) as HTMLButtonElement;
    expect(saveButton.disabled).toBe(true);
  });

  it('still requires a non-empty query for non-metric panels', () => {
    const barPanel: PanelConfig = {
      id: 'panel-bar-1',
      title: 'Empty Bar Panel',
      query: '',
      queryMode: 'piped',
      visualizationType: 'bar',
      visualizationConfig: {},
      timeRangeMode: 'dashboard',
      drilldownEnabled: true,
    };

    render(<PanelEditor panel={barPanel} onSave={vi.fn()} onCancel={vi.fn()} />);
    const saveButton = screen.getByRole('button', { name: 'Update panel' }) as HTMLButtonElement;
    expect(saveButton.disabled).toBe(true);
  });
});
