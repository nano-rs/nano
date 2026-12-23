// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// NAN-5449: the event retention control on Settings -> Storage. It shows the
// real TTL and who set it, saves through PUT
// /api/settings/storage/clickhouse/retention, confirms before a reduction,
// validates the range, and is read-only without settings:retention.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import type { ClickHouseStorageStats, StorageOverview } from '@/lib/api';

const mock = vi.hoisted(() => ({
  api: {
    updateClickHouseRetention: vi.fn(),
    getStorageOverview: vi.fn(),
  },
  perms: new Set<string>(['settings:retention']),
  toast: vi.fn(),
}));
vi.mock('@/lib/api', () => ({ api: mock.api }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mock.toast }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => undefined }));
vi.mock('@/hooks/use-capabilities', () => ({ useCapabilities: () => ({ capabilities: { storageTiering: false } }) }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mock.perms.has(p),
    hasAnyPermission: (ps: string[]) => ps.some((p) => mock.perms.has(p)),
  }),
}));
vi.mock('@/components/DiskSpaceBanner', () => ({ DiskUsageNotice: () => null }));
import { RetentionPanel, RetentionSettings, formatStorageBytesBinary } from './RetentionSettings';

const stats = (over: Partial<ClickHouseStorageStats> = {}): ClickHouseStorageStats => ({
  total_size_bytes: 1,
  total_size_pretty: '1 B',
  row_count: 1,
  partition_count: 1,
  parts_count: 1,
  oldest_log: null,
  newest_log: null,
  compression_ratio: 5,
  uncompressed_size_bytes: 5,
  ttl_days: 365,
  retention_source: null,
  deployment_retention_days: null,
  ...over,
});

beforeEach(() => {
  mock.perms = new Set(['settings:retention']);
  mock.api.updateClickHouseRetention.mockReset().mockResolvedValue({ success: true, retention_days: 0, message: '' });
});
afterEach(cleanup);

test('shows the real TTL and its source', () => {
  render(
    <RetentionPanel
      stats={stats({ ttl_days: 90, retention_source: 'deployment', deployment_retention_days: 90 })}
      diskDays={40}
      onSaved={vi.fn()}
    />,
  );
  expect(screen.getByTestId('retention-current').textContent).toBe('90 days');
  expect(screen.getByText(/set by deployment \(90 days\)/)).toBeTruthy();
  expect(screen.queryByText(/NANO_RETENTION_DAYS/)).toBeNull();
  expect(screen.getByText(/disk holds ~40 days/)).toBeTruthy();
});

test('raising retention saves without a confirmation', async () => {
  const onSaved = vi.fn();
  render(<RetentionPanel stats={stats({ ttl_days: 30 })} diskDays={null} onSaved={onSaved} />);
  fireEvent.change(screen.getByLabelText('Retention in days'), { target: { value: '90' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(mock.api.updateClickHouseRetention).toHaveBeenCalledWith(90));
  expect(onSaved).toHaveBeenCalledWith(90);
});

test('reducing retention asks first', async () => {
  render(<RetentionPanel stats={stats({ ttl_days: 365 })} diskDays={null} onSaved={vi.fn()} />);
  fireEvent.change(screen.getByLabelText('Retention in days'), { target: { value: '30' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  expect(mock.api.updateClickHouseRetention).not.toHaveBeenCalled();
  fireEvent.click(await screen.findByRole('button', { name: 'Reduce retention' }));
  await waitFor(() => expect(mock.api.updateClickHouseRetention).toHaveBeenCalledWith(30));
});

test('an unknown current retention always asks first', async () => {
  render(<RetentionPanel stats={stats({ ttl_days: null })} diskDays={null} onSaved={vi.fn()} />);
  expect(screen.getByTestId('retention-current').textContent).toBe('unknown');
  fireEvent.change(screen.getByLabelText('Retention in days'), { target: { value: '30' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  expect(mock.api.updateClickHouseRetention).not.toHaveBeenCalled();
  expect(await screen.findByText(/could not be read/)).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Reduce retention' }));
  await waitFor(() => expect(mock.api.updateClickHouseRetention).toHaveBeenCalledWith(30));
});

test('out-of-range values cannot be saved', () => {
  render(<RetentionPanel stats={stats()} diskDays={null} onSaved={vi.fn()} />);
  const input = screen.getByLabelText('Retention in days');
  for (const bad of ['0', '3651', '12.5', 'abc']) {
    fireEvent.change(input, { target: { value: bad } });
    expect((screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText(/whole number of days, 1-3650/)).toBeTruthy();
  }
  fireEvent.change(input, { target: { value: '3' } });
  expect(screen.getByText(/Under 7 days/)).toBeTruthy();
});

test('read-only without settings:retention', () => {
  mock.perms = new Set();
  render(<RetentionPanel stats={stats()} diskDays={null} onSaved={vi.fn()} />);
  expect(screen.queryByLabelText('Retention in days')).toBeNull();
  expect(screen.getByTestId('retention-current').textContent).toBe('365 days');
});

test('pending_engine_apply does not fabricate immediate synced success and renders pending notice', async () => {
  const onSaved = vi.fn();
  const onUpdated = vi.fn();
  mock.api.updateClickHouseRetention.mockResolvedValue({
    success: true,
    retention_days: 90,
    engine_retention_days: 30,
    pending_retention_days: 90,
    sync_status: 'pending_engine_apply',
    message: 'Saved to policy file; restart nano-spool to apply.',
  });

  render(
    <RetentionPanel
      stats={stats({
        ttl_days: 30,
        effective_retention_days: 30,
        engine_retention_days: 30,
        retention_sync_status: 'synced',
      })}
      diskDays={null}
      onSaved={onSaved}
      onUpdated={onUpdated}
    />,
  );
  fireEvent.change(screen.getByLabelText('Retention in days'), { target: { value: '90' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(onUpdated).toHaveBeenCalled());
  expect(onSaved).not.toHaveBeenCalled();
  expect(mock.toast).toHaveBeenCalledWith(
    expect.objectContaining({
      title: 'Retention saved (pending engine apply)',
      description: 'Saved to policy file; restart nano-spool to apply.',
    }),
  );

  cleanup();
  render(
    <RetentionPanel
      stats={stats({
        ttl_days: 30,
        effective_retention_days: 30,
        engine_retention_days: 30,
        pending_retention_days: 90,
        retention_sync_status: 'pending_engine_apply',
      })}
      diskDays={null}
      onSaved={vi.fn()}
    />,
  );
  expect(screen.getByTestId('retention-current').textContent).toBe('30 days');
  expect(screen.getByTestId('retention-pending-notice').textContent).toContain('90 days');
});

test('formatStorageBytesBinary uses base-1024 units and formats 0 as 0 B', () => {
  expect(formatStorageBytesBinary(0)).toBe('0 B');
  expect(formatStorageBytesBinary(512)).toBe('512 B');
  expect(formatStorageBytesBinary(1024)).toBe('1.0 KiB');
  expect(formatStorageBytesBinary(1024 * 1024)).toBe('1.0 MiB');
  expect(formatStorageBytesBinary(2 * 1024 * 1024 * 1024)).toBe('2.0 GiB');
});

test('removes 1-tab shell, titles page Storage & Retention, redirects legacy ?tab= links, shows inline Metadata database size, positions 70/80/90 ticks, and uses nano/spool copy (UI-010, UI-012, UI-018, UI-025, UI-029)', async () => {
  const overview: StorageOverview = {
    clickhouse_enabled: true,
    clickhouse: stats({ total_size_pretty: '12.4 GiB', row_count: 42000, ttl_days: 90 }),
    postgres: {
      total_size_bytes: 15_000_000,
      total_size_pretty: '14.3 MB',
      log_count: 0,
      chunk_count: 42,
      compressed_chunks: 0,
      oldest_log: null,
      newest_log: null,
    },
    disk_pressure: {
      level: 'normal',
      used_bytes: 50_000_000_000,
      free_bytes: 50_000_000_000,
      total_bytes: 100_000_000_000,
      usage_fraction: 0.5,
      low_watermark: 0.7,
      high_watermark: 0.8,
      critical_threshold: 0.9,
      emergency_threshold: 0.95,
      estimated_retention_days: 120,
      partitions_dropped: 0,
      ingestion_paused: false,
    },
    ingestion: {
      paused: false,
      source: null,
      paused_at: null,
      paused_by: null,
      reason: null,
      auto_pause_enabled: true,
      clickhouse_guard: 'absent',
      clickhouse_users: [],
    },
  };
  mock.api.getStorageOverview.mockResolvedValue(overview);

  function LocationProbe() {
    const loc = useLocation();
    return <span data-testid="loc">{`${loc.pathname}${loc.search}`}</span>;
  }

  for (const legacyUrl of [
    '/settings/storage?tab=postgres',
    '/settings/storage?tab=clickhouse',
    '/settings/storage?tab=nanostore',
  ]) {
    render(
      <MemoryRouter initialEntries={[legacyUrl]}>
        <LocationProbe />
        <RetentionSettings />
      </MemoryRouter>,
    );

    // UI-012: no 1-tab shell; page is titled "Storage & Retention" and strips legacy ?tab= params.
    const metaRow = await screen.findByTestId('metadata-db-size');
    expect(screen.getByRole('heading', { name: 'Storage & Retention' })).toBeTruthy();
    expect(screen.queryByRole('tablist')).toBeNull();
    expect(screen.queryByRole('tab')).toBeNull();
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/settings/storage'));

    // UI-010: inline Metadata database size is shown; mislabeled Records cell is gone.
    expect(metaRow.textContent).toContain('Metadata database size');
    expect(metaRow.textContent).toContain('14.3 MB');
    expect(screen.queryByText(/alerts, rules, cases/i)).toBeNull();

    // UI-029: display strings use nano/spool instead of nanostore.
    expect(screen.getByText(/nano\/spool accepting ingest writes/i)).toBeTruthy();
    expect(screen.queryByText(/nanostore/i)).toBeNull();

    // UI-018: retention help text has no raw env vars or policy filenames.
    expect(screen.queryByText(/retention_policy\.json/i)).toBeNull();
    expect(screen.queryByText(/NANO_OCSF_RETENTION_DAYS/i)).toBeNull();

    // UI-025: 70/80/90 ticks sit at exact percentages with a non-colliding legend.
    expect(screen.getByTestId('disk-tick-low').style.left).toBe('70%');
    expect(screen.getByTestId('disk-tick-high').style.left).toBe('80%');
    expect(screen.getByTestId('disk-tick-critical').style.left).toBe('90%');
    const legend = screen.getByTestId('disk-thresholds-legend').textContent ?? '';
    expect(legend).toContain('low 70%');
    expect(legend).toContain('high 80%');
    expect(legend).toContain('critical 90%');

    cleanup();
  }
});
