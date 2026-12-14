// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ReportDefinition, ReportRun } from '@/lib/api';

const m = vi.hoisted(() => ({
  permissions: new Set<string>(['search:view', 'search:execute', 'dashboards:view']),
  listReports: vi.fn(),
  getReportRuns: vi.fn(),
  getReportRun: vi.fn(),
  runReport: vi.fn(),
  updateReport: vi.fn(),
  deleteReport: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1' },
    hasPermission: (p: string) => m.permissions.has(p),
  }),
}));

vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: vi.fn() }),
}));

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  api: {
    reports: {
      listReports: m.listReports,
      getReportRuns: m.getReportRuns,
      getReportRun: m.getReportRun,
      runReport: m.runReport,
      updateReport: m.updateReport,
      deleteReport: m.deleteReport,
    },
  },
}));

import { Reports } from './Reports';
import { formatCustomTimeRangeLabel } from '@/components/reports/ScheduleReportDialog';

const sampleReport: ReportDefinition = {
  id: 'rep_1',
  owner_id: 'u1',
  owner_name: 'Alice',
  name: 'Failed Auth Summary',
  source_type: 'search',
  source_query: 'class_uid=3002 status_id=2',
  time_range_seconds: 86400,
  cron_expression: '0 8 * * *',
  enabled: true,
  retention_runs: 20,
  last_run_at: '2026-12-05T08:00:00Z',
  last_run_status: 'failed',
  last_run_error: 'DuckDB query timed out after 60s',
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-05T08:00:00Z',
};

const failedRun: ReportRun = {
  id: 'reprun_1',
  definition_id: 'rep_1',
  status: 'failed',
  triggered_by: 'schedule',
  started_at: '2026-12-05T08:00:00Z',
  duration_ms: 60012,
  truncated: false,
  artifact_truncated: false,
  error: 'DuckDB query timed out after 60s (detail)',
  artifacts: [],
};

beforeEach(() => {
  m.permissions = new Set(['search:view', 'search:execute', 'dashboards:view']);
  m.listReports.mockReset().mockResolvedValue([sampleReport]);
  m.getReportRuns.mockReset().mockResolvedValue([failedRun]);
  m.getReportRun.mockReset().mockResolvedValue({ run: failedRun, artifacts: [] });
  m.runReport.mockReset();
  m.updateReport.mockReset();
  m.deleteReport.mockReset();
});

afterEach(cleanup);

describe('Reports page fixes', () => {
  it('shows last_run_error on definition row and lets failed runs expand to reveal run.error', async () => {
    render(
      <MemoryRouter initialEntries={['/reports?report=rep_1']}>
        <Routes>
          <Route path="/reports" element={<Reports />} />
        </Routes>
      </MemoryRouter>,
    );

    // Deep link ?report=rep_1 auto-expands rep_1 and displays last_run_error on the definition row.
    expect(await screen.findByText('DuckDB query timed out after 60s')).toBeTruthy();
    // Run history auto-loaded because ?report=rep_1 expanded the definition row.
    const triggerCell = await screen.findByText('schedule');
    fireEvent.click(triggerCell.closest('tr')!);

    expect(await screen.findByText('DuckDB query timed out after 60s (detail)')).toBeTruthy();
    expect(m.getReportRun).not.toHaveBeenCalled();
  });

  it('gates New report, Run now, More actions, and Enable switch on search:execute', async () => {
    m.permissions = new Set(['search:view']);

    render(
      <MemoryRouter initialEntries={['/reports']}>
        <Routes>
          <Route path="/reports" element={<Reports />} />
        </Routes>
      </MemoryRouter>,
    );

    expect(await screen.findByText('Failed Auth Summary')).toBeTruthy();
    expect(screen.queryByRole('button', { name: /New report/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Run now/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /More actions/i })).toBeNull();
    const toggle = screen.getByRole('switch') as HTMLButtonElement;
    expect(toggle.disabled).toBe(true);
  });

  it('formats custom time_range_seconds cleanly for ScheduleReportDialog', () => {
    expect(formatCustomTimeRangeLabel(14400)).toBe('Custom (4 hours)');
    expect(formatCustomTimeRangeLabel(1800)).toBe('Custom (30 minutes)');
    expect(formatCustomTimeRangeLabel(172800)).toBe('Custom (2 days)');
    expect(formatCustomTimeRangeLabel(95)).toBe('Custom (95s)');
  });
});
