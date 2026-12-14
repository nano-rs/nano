// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  MigrationProgressBanner,
  formatMigrationEta,
  formatReclaimGb,
  formatSyncedBackDate,
} from './MigrationProgressBanner';
import type { StorageMigrationStatusResponse } from '@/lib/api/storage-migration';

function makeStatus(
  overrides: Partial<StorageMigrationStatusResponse> = {},
): StorageMigrationStatusResponse {
  return {
    status: 'running',
    active: true,
    job_id: '11111111-2222-3333-4444-555555555555',
    tenant_id: 'default',
    source_table: 'ocsf_logs',
    cutover_ts: '2026-11-10T00:00:00.000Z',
    retention_floor_ts: '2026-10-10T00:00:00.000Z',
    min_ts_migrated: '2026-11-05T12:00:00.000Z',
    priority_from_ts: null,
    priority_to_ts: null,
    rows_migrated: 500_000,
    bytes_migrated: 512_000_000,
    total_estimated_rows: 1_000_000,
    max_eps: 2000,
    max_mb_per_sec: 20,
    percent_complete: 50.0,
    estimated_remaining_secs: 4_500,
    priority_active: false,
    last_error: null,
    decommission_verified: false,
    decommission_reclaim_bytes: 0,
    daily_parity: [],
    drainer_running: true,
    can_admin: false,
    created_at: '2026-11-10T00:00:00.000Z',
    updated_at: '2026-11-10T01:00:00.000Z',
    ...overrides,
  };
}

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

beforeEach(() => {
  localStorage.clear();
});

afterEach(() => {
  cleanup();
});

describe('MigrationProgressBanner', () => {
  it('silently hides when status is idle or API returns error/404', async () => {
    const idleFetch = vi.fn().mockResolvedValue(makeStatus({ status: 'idle', active: false }));
    const { container } = renderWithQuery(
      <MigrationProgressBanner
        searchRangeStart="2026-11-01T00:00:00Z"
        searchRangeEnd="2026-11-10T00:00:00Z"
        fetchStatus={idleFetch}
        pollIntervalMs={0}
      />,
    );
    await waitFor(() => expect(idleFetch).toHaveBeenCalledTimes(1));
    expect(container.firstChild).toBeNull();

    cleanup();
    const errorFetch = vi.fn().mockRejectedValue(new Error('404 Not Found'));
    const { container: errContainer } = renderWithQuery(
      <MigrationProgressBanner
        searchRangeStart="2026-11-01T00:00:00Z"
        searchRangeEnd="2026-11-10T00:00:00Z"
        fetchStatus={errorFetch}
        pollIntervalMs={0}
      />,
    );
    await waitFor(() => expect(errorFetch).toHaveBeenCalledTimes(1));
    expect(errContainer.firstChild).toBeNull();
  });

  it('hides progress banner when searched range is already newer than min_ts_migrated', async () => {
    const fetchStatus = vi.fn().mockResolvedValue(
      makeStatus({
        status: 'running',
        min_ts_migrated: '2026-11-05T12:00:00.000Z',
      }),
    );
    const { container } = renderWithQuery(
      <MigrationProgressBanner
        searchRangeStart="2026-11-06T00:00:00.000Z"
        searchRangeEnd="2026-11-10T00:00:00.000Z"
        fetchStatus={fetchStatus}
        pollIntervalMs={0}
      />,
    );
    await waitFor(() => expect(fetchStatus).toHaveBeenCalledTimes(1));
    expect(container.firstChild).toBeNull();
  });

  it('renders progress banner and submits clamped priority-range jump on click', async () => {
    const initial = makeStatus({
      status: 'running',
      min_ts_migrated: '2026-11-05T12:00:00.000Z',
      percent_complete: 42.5,
      estimated_remaining_secs: 4_500,
    });
    const prioritized = makeStatus({
      ...initial,
      priority_from_ts: '2026-11-01T00:00:00.000Z',
      priority_to_ts: '2026-11-05T12:00:00.000Z',
      priority_active: true,
    });
    const fetchStatus = vi.fn().mockResolvedValue(initial);
    const onPrioritize = vi.fn().mockResolvedValue(prioritized);

    renderWithQuery(
      <MigrationProgressBanner
        searchRangeStart="2026-11-01T00:00:00.000Z"
        searchRangeEnd="2026-11-10T00:00:00.000Z"
        fetchStatus={fetchStatus}
        onPrioritize={onPrioritize}
        pollIntervalMs={0}
      />,
    );

    const banner = await screen.findByTestId('migration-progress-banner');
    expect(banner.textContent).toContain('Historical ClickHouse backfill in progress');
    expect(banner.textContent).toContain('2026-11-05 12:00 UTC');
    expect(banner.textContent).toContain('42.5%');
    expect(banner.textContent).toContain('1h 15m');

    fireEvent.click(screen.getByRole('button', { name: /Prioritize this date range/i }));

    await waitFor(() =>
      expect(onPrioritize).toHaveBeenCalledWith({
        source_table: 'ocsf_logs',
        priority_from_ts: '2026-11-01T00:00:00.000Z',
        priority_to_ts: '2026-11-05T12:00:00.000Z',
      }),
    );
    expect(await screen.findByText(/Range prioritized/i)).toBeTruthy();
  });

  it('shows paused indicator when backfill is paused', async () => {
    const fetchStatus = vi.fn().mockResolvedValue(
      makeStatus({
        status: 'paused',
        min_ts_migrated: '2026-11-05T12:00:00.000Z',
      }),
    );
    renderWithQuery(
      <MigrationProgressBanner
        searchRangeStart="2026-11-01T00:00:00.000Z"
        searchRangeEnd="2026-11-04T00:00:00.000Z"
        fetchStatus={fetchStatus}
        pollIntervalMs={0}
      />,
    );

    const banner = await screen.findByTestId('migration-progress-banner');
    expect(banner.textContent).toContain('(paused)');
  });

  it('renders dismissible decommission-verified banner for admins and hides for non-admins', async () => {
    const completed = makeStatus({
      status: 'completed',
      active: false,
      percent_complete: 100,
      decommission_verified: true,
      decommission_reclaim_bytes: 12_884_901_888, // 12.0 GiB
      can_admin: false,
    });

    // Non-admin must NOT see decommission banner
    const nonAdminFetch = vi.fn().mockResolvedValue(completed);
    const { container: nonAdminContainer } = renderWithQuery(
      <MigrationProgressBanner
        searchRangeStart="2026-11-01T00:00:00.000Z"
        searchRangeEnd="2026-11-10T00:00:00.000Z"
        canAdmin={false}
        fetchStatus={nonAdminFetch}
        pollIntervalMs={0}
      />,
    );
    await waitFor(() => expect(nonAdminFetch).toHaveBeenCalledTimes(1));
    expect(nonAdminContainer.firstChild).toBeNull();

    cleanup();

    // Admin sees banner and can dismiss it
    const adminFetch = vi.fn().mockResolvedValue(completed);
    renderWithQuery(
      <MigrationProgressBanner
        searchRangeStart="2026-11-01T00:00:00.000Z"
        searchRangeEnd="2026-11-10T00:00:00.000Z"
        canAdmin={true}
        fetchStatus={adminFetch}
        onDismiss={vi.fn().mockResolvedValue({ ...completed, decommission_dismissed: true })}
        pollIntervalMs={0}
      />,
    );

    const doneBanner = await screen.findByTestId('migration-decommission-banner');
    expect(doneBanner.textContent).toContain('Historical migration 100% complete');
    expect(doneBanner.textContent).toContain('safe to stop/remove ClickHouse');
    expect(doneBanner.textContent).toContain('12 GB');

    fireEvent.click(screen.getByRole('button', { name: /Dismiss migration complete banner/i }));
    await waitFor(() =>
      expect(screen.queryByTestId('migration-decommission-banner')).toBeNull(),
    );
  });

  it('stays hidden when the server reports the banner dismissed, even with empty localStorage', async () => {
    expect(localStorage.length).toBe(0);
    const fetchStatus = vi.fn().mockResolvedValue(
      makeStatus({
        status: 'completed',
        active: false,
        percent_complete: 100,
        decommission_verified: true,
        decommission_reclaim_bytes: 12_884_901_888,
        decommission_dismissed: true,
        can_admin: true,
      }),
    );
    const { container } = renderWithQuery(
      <MigrationProgressBanner canAdmin fetchStatus={fetchStatus} pollIntervalMs={0} />,
    );
    await waitFor(() => expect(fetchStatus).toHaveBeenCalledTimes(1));
    expect(container.firstChild).toBeNull();
  });

  it('dismiss hides immediately and persists server-side with the job source_table', async () => {
    const completed = makeStatus({
      status: 'completed',
      active: false,
      source_table: 'logs',
      percent_complete: 100,
      decommission_verified: true,
      decommission_reclaim_bytes: 12_884_901_888,
      decommission_dismissed: false,
      can_admin: true,
    });
    // Never-resolving server call: the banner must hide optimistically, not
    // wait for the round-trip.
    const onDismiss = vi.fn(() => new Promise<StorageMigrationStatusResponse>(() => {}));
    renderWithQuery(
      <MigrationProgressBanner
        canAdmin
        fetchStatus={vi.fn().mockResolvedValue(completed)}
        onDismiss={onDismiss}
        pollIntervalMs={0}
      />,
    );
    await screen.findByTestId('migration-decommission-banner');
    fireEvent.click(screen.getByRole('button', { name: /Dismiss migration complete banner/i }));
    expect(screen.queryByTestId('migration-decommission-banner')).toBeNull();
    await waitFor(() => expect(onDismiss).toHaveBeenCalledTimes(1));
    expect(onDismiss).toHaveBeenCalledWith({ source_table: 'logs' });
  });

  it('writes the server response into the status cache and swallows dismiss errors', async () => {
    const completed = makeStatus({
      status: 'completed',
      active: false,
      percent_complete: 100,
      decommission_verified: true,
      decommission_reclaim_bytes: 1_073_741_824,
      can_admin: true,
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const onDismiss = vi.fn().mockResolvedValue({ ...completed, decommission_dismissed: true });
    render(
      <QueryClientProvider client={client}>
        <MigrationProgressBanner
          canAdmin
          fetchStatus={vi.fn().mockResolvedValue(completed)}
          onDismiss={onDismiss}
          pollIntervalMs={0}
        />
      </QueryClientProvider>,
    );
    await screen.findByTestId('migration-decommission-banner');
    fireEvent.click(screen.getByRole('button', { name: /Dismiss migration complete banner/i }));
    await waitFor(() =>
      expect(
        (client.getQueryData(['storage-migration-status']) as StorageMigrationStatusResponse)
          .decommission_dismissed,
      ).toBe(true),
    );

    // An older backend without the endpoint (404) must not break or re-show it.
    cleanup();
    localStorage.clear();
    const failing = vi.fn().mockRejectedValue(new Error('Request failed (404)'));
    renderWithQuery(
      <MigrationProgressBanner
        canAdmin
        fetchStatus={vi.fn().mockResolvedValue({ ...completed, job_id: 'other-job' })}
        onDismiss={failing}
        pollIntervalMs={0}
      />,
    );
    await screen.findByTestId('migration-decommission-banner');
    fireEvent.click(screen.getByRole('button', { name: /Dismiss migration complete banner/i }));
    await waitFor(() => expect(failing).toHaveBeenCalledTimes(1));
    expect(screen.queryByTestId('migration-decommission-banner')).toBeNull();
    expect(screen.queryByText(/404/)).toBeNull();
  });

  it('re-shows the banner when a newer cutover re-arms the same job_id with decommission_dismissed=false', async () => {
    const firstCutover = makeStatus({
      status: 'completed',
      active: false,
      job_id: 'same-job-id',
      cutover_ts: '2026-11-10T00:00:00Z',
      percent_complete: 100,
      decommission_verified: true,
      decommission_reclaim_bytes: 12_884_901_888,
      decommission_dismissed: false,
      can_admin: true,
    });
    // Simulate stale localStorage from an older version keyed by job_id alone.
    localStorage.setItem('nanosiem_storage_migration_decommission_dismissed:same-job-id', '1');

    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const onDismiss = vi.fn().mockResolvedValue({ ...firstCutover, decommission_dismissed: true });
    render(
      <QueryClientProvider client={client}>
        <MigrationProgressBanner
          canAdmin
          fetchStatus={vi.fn().mockResolvedValue(firstCutover)}
          onDismiss={onDismiss}
          pollIntervalMs={0}
        />
      </QueryClientProvider>,
    );

    // Server authoritatively says false -> stale localStorage must not hide it.
    await screen.findByTestId('migration-decommission-banner');
    fireEvent.click(screen.getByRole('button', { name: /Dismiss migration complete banner/i }));
    await waitFor(() =>
      expect(screen.queryByTestId('migration-decommission-banner')).toBeNull(),
    );

    // Later rollback + newer cutover advances cutover_ts on the same job_id and clears dismissal.
    client.setQueryData(['storage-migration-status'], {
      ...firstCutover,
      cutover_ts: '2026-11-20T00:00:00Z',
      decommission_dismissed: false,
    });
    await screen.findByTestId('migration-decommission-banner');
  });

  it('formats dates, ETAs, and reclaimable GB consistently', () => {
    expect(formatSyncedBackDate('2026-10-15T08:05:00Z')).toBe('2026-10-15 08:05 UTC');
    expect(formatMigrationEta(30)).toBe('< 1m');
    expect(formatMigrationEta(720)).toBe('12m');
    expect(formatMigrationEta(5_400)).toBe('1h 30m');
    expect(formatMigrationEta(100_800)).toBe('1d 4h');
    expect(formatMigrationEta(null)).toBe('calculating');
    expect(formatReclaimGb(12_884_901_888)).toBe('12 GB');
    expect(formatReclaimGb(5_905_580_032)).toBe('5.5 GB');
  });
});
