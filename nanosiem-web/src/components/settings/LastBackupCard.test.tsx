// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  getBackupStatus: vi.fn(),
  flags: { airGap: false, managed: false },
  operator: 'self-run' as 'self-run' | 'hosted',
}));

vi.mock('@/lib/api', () => ({
  api: {
    systemHealth: {
      getBackupStatus: () => mocks.getBackupStatus(),
    },
  },
}));
vi.mock('@/hooks/use-air-gap', () => ({
  useDeploymentFlags: () => mocks.flags,
}));
vi.mock('@/hooks/use-tier', () => ({
  useTier: () => ({
    entitlement: { edition: 'enterprise', operator: mocks.operator, capacity_gb_per_day: 50 },
  }),
}));

import { LastBackupCard } from './LastBackupCard';

function renderCard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <LastBackupCard />
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  document.querySelectorAll('meta[name="nano-hosted-ingest"]').forEach((el) => el.remove());
  mocks.flags = { airGap: false, managed: false };
  mocks.operator = 'self-run';
  mocks.getBackupStatus.mockResolvedValue({ configured: false, enabled: false, stale: false });
});

afterEach(() => {
  cleanup();
  document.querySelectorAll('meta[name="nano-hosted-ingest"]').forEach((el) => el.remove());
});

describe('LastBackupCard hosted CLI hiding (UI-018)', () => {
  it('shows the scripts/nano CLI setup command on self-hosted installs', async () => {
    renderCard();
    expect(await screen.findByText(/scripts\/nano backup-schedule --configure/)).toBeTruthy();
    expect(screen.getByRole('link', { name: 'docs' })).toBeTruthy();
  });

  it('hides the scripts/nano CLI command on Cloudflare hosted enclaves', async () => {
    const meta = document.createElement('meta');
    meta.setAttribute('name', 'nano-hosted-ingest');
    meta.setAttribute('content', 'https-only');
    document.head.appendChild(meta);

    renderCard();
    expect(await screen.findByText(/Backups are managed by the nano platform/i)).toBeTruthy();
    expect(screen.queryByText(/scripts\/nano/)).toBeNull();
    expect(screen.queryByRole('link', { name: 'docs' })).toBeNull();
  });

  it('hides the scripts/nano CLI command on managed or hosted-operator installs', async () => {
    mocks.flags = { airGap: false, managed: true };
    renderCard();
    expect(await screen.findByText(/Backups are managed by the nano platform/i)).toBeTruthy();
    expect(screen.queryByText(/scripts\/nano/)).toBeNull();

    cleanup();
    mocks.flags = { airGap: false, managed: false };
    mocks.operator = 'hosted';
    renderCard();
    expect(await screen.findByText(/Backups are managed by the nano platform/i)).toBeTruthy();
    expect(screen.queryByText(/scripts\/nano/)).toBeNull();
  });
});
