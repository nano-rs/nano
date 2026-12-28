// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';

const mocks = vi.hoisted(() => ({
  dashboards: [] as Array<{ id: string; name: string; panel_count: number }>,
  getDashboard: vi.fn(),
  createDashboard: vi.fn(),
  updateDashboard: vi.fn(),
  navigate: vi.fn(),
}));

vi.mock('react-router-dom', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-router-dom')>();
  return {
    ...actual,
    useNavigate: () => mocks.navigate,
  };
});

vi.mock('@/hooks/use-api', () => ({
  useDashboards: () => ({ data: mocks.dashboards, loading: false }),
  useCreateDashboard: () => ({ mutate: mocks.createDashboard, loading: false }),
  useUpdateDashboard: () => ({ mutate: mocks.updateDashboard, loading: false }),
}));

vi.mock('@/lib/api', () => ({
  api: {
    getDashboard: (...args: unknown[]) => mocks.getDashboard(...args),
  },
}));

import { AddToDashboardDialog } from './AddToDashboardDialog';

beforeAll(() => {
  if (!globalThis.ResizeObserver) {
    globalThis.ResizeObserver = class ResizeObserver {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  }
  if (!window.matchMedia) {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addEventListener: () => {},
        removeEventListener: () => {},
        addListener: () => {},
        removeListener: () => {},
        dispatchEvent: () => false,
      }),
    });
  }
});

beforeEach(() => {
  vi.clearAllMocks();
  mocks.dashboards = [{ id: 'dash_1', name: 'SOC Overview', panel_count: 1 }];
});

afterEach(cleanup);

describe('AddToDashboardDialog (NAN-6253)', () => {
  it('preserves layout variables, defaultTimeRange, autoRun and passes expected_updated_at on append', async () => {
    const existingVariables = [
      {
        name: 'host',
        label: 'Host',
        type: 'textbox' as const,
        defaultValue: 'wkst-01',
      },
    ];
    const defaultTimeRange = { type: 'preset', preset: 'Last 7 days' };

    mocks.getDashboard.mockResolvedValue({
      id: 'dash_1',
      name: 'SOC Overview',
      updated_at: '2026-12-27T18:00:00Z',
      panels: [
        {
          id: 'p_existing',
          title: 'Existing Panel',
          query: '* | stats count',
          queryMode: 'piped',
          visualizationType: 'single_value',
          visualizationConfig: {},
          timeRangeMode: 'dashboard',
          drilldownEnabled: true,
        },
      ],
      layout: {
        columns: 12,
        rowHeight: 90,
        items: [{ i: 'p_existing', x: 0, y: 0, w: 6, h: 4 }],
        variables: existingVariables,
        defaultTimeRange,
        autoRun: false,
      },
    });
    mocks.updateDashboard.mockResolvedValue({ id: 'dash_1' });

    render(
      <MemoryRouter>
        <AddToDashboardDialog
          open
          onOpenChange={vi.fn()}
          query='class_uid=3002 status_id=2 | stats count by user.name'
          queryMode="piped"
          timeRange={{ type: 'preset', preset: 'Last 24 hours' }}
        />
      </MemoryRouter>,
    );

    fireEvent.change(screen.getByPlaceholderText('Enter a title for this panel'), {
      target: { value: 'Failed Logons' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Add panel' }));

    await waitFor(() => expect(mocks.updateDashboard).toHaveBeenCalledTimes(1));

    const [{ id, data }] = mocks.updateDashboard.mock.calls[0];
    expect(id).toBe('dash_1');
    expect(data.expected_updated_at).toBe('2026-12-27T18:00:00Z');
    expect(data.panels).toHaveLength(2);
    expect(data.layout.variables).toEqual(existingVariables);
    expect(data.layout.defaultTimeRange).toEqual(defaultTimeRange);
    expect(data.layout.autoRun).toBe(false);
    expect(data.layout.rowHeight).toBe(90);
    expect(data.layout.items).toHaveLength(2);
    expect(data.layout.items[1].y).toBe(4);
  });

  it('creates new dashboards with private visibility by default', async () => {
    mocks.dashboards = [];
    mocks.createDashboard.mockResolvedValue({ id: 'dash_new' });

    render(
      <MemoryRouter>
        <AddToDashboardDialog
          open
          onOpenChange={vi.fn()}
          query='class_uid=4003 | stats count by query.hostname'
          queryMode="piped"
          timeRange={{ type: 'preset', preset: 'Last 24 hours' }}
        />
      </MemoryRouter>,
    );

    fireEvent.change(screen.getByPlaceholderText('Enter a title for this panel'), {
      target: { value: 'Top DNS Queries' },
    });
    fireEvent.change(screen.getByPlaceholderText('Enter dashboard name'), {
      target: { value: 'DNS Investigation' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Create dashboard' }));

    await waitFor(() => expect(mocks.createDashboard).toHaveBeenCalledTimes(1));
    expect(mocks.createDashboard).toHaveBeenCalledWith(
      expect.objectContaining({
        name: 'DNS Investigation',
        visibility: 'private',
      }),
    );
  });

  it('shows a user-friendly conflict notice on 409 optimistic-concurrency mismatch', async () => {
    mocks.getDashboard.mockResolvedValue({
      id: 'dash_1',
      name: 'SOC Overview',
      updated_at: '2026-12-27T18:00:00Z',
      panels: [],
      layout: { columns: 12, rowHeight: 80, items: [] },
    });
    const conflictErr = Object.assign(new Error('HTTP 409: conflict'), { status: 409 });
    mocks.updateDashboard.mockRejectedValue(conflictErr);

    render(
      <MemoryRouter>
        <AddToDashboardDialog
          open
          onOpenChange={vi.fn()}
          query='class_uid=3002 | stats count'
          queryMode="piped"
          timeRange={{ type: 'preset', preset: 'Last 24 hours' }}
        />
      </MemoryRouter>,
    );

    fireEvent.change(screen.getByPlaceholderText('Enter a title for this panel'), {
      target: { value: 'Concurrent Panel' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Add panel' }));

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain(
      'This dashboard changed while you had it open. Try adding again.',
    );
  });
});
