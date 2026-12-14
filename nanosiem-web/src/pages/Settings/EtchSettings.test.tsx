// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import type { EtchAutoHealSettings } from '@/lib/api/parsers-forge';

const getAutoHealSettings = vi.hoisted(() => vi.fn());
const updateAutoHealSettings = vi.hoisted(() => vi.fn());
const toast = vi.hoisted(() => vi.fn());
const perms = vi.hoisted(() => ({ list: ['settings:system', 'settings:view'] as string[] }));

vi.mock('@/lib/api', () => ({
  api: {
    parsersForge: {
      getAutoHealSettings,
      updateAutoHealSettings,
    },
  },
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: (p: string) => perms.list.includes(p) }),
}));

import { EtchSettings } from './EtchSettings';

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <EtchSettings />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const defaultSettings: EtchAutoHealSettings = {
  enabled: true,
  effective_enabled: true,
  env_override: null,
  use_ai_provider: false,
  max_heals_per_day: 20,
  min_quarantine_samples: 10,
  heals_today: 2,
  last_cycle_at: '2026-12-04T00:15:00Z',
  last_action: 'Auto-repaired parser gcp_logging_ocsf (rev 2)',
};

beforeEach(() => {
  perms.list = ['settings:system', 'settings:view'];
  getAutoHealSettings.mockReset();
  updateAutoHealSettings.mockReset();
  toast.mockReset();
});

afterEach(() => {
  cleanup();
});

test('renders active by default and lets admins toggle auto-heal off and save', async () => {
  getAutoHealSettings.mockResolvedValue(defaultSettings);
  updateAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    enabled: false,
    effective_enabled: false,
  });

  renderPage();

  const toggle = await screen.findByTestId('etch-auto-heal-toggle');
  expect(toggle.getAttribute('aria-checked')).toBe('true');
  expect(screen.getByTestId('etch-effective-state').textContent).toBe('Active');

  fireEvent.click(toggle);
  expect(toggle.getAttribute('aria-checked')).toBe('false');

  const save = screen.getByTestId('etch-save-button');
  fireEvent.click(save);

  await waitFor(() => {
    expect(updateAutoHealSettings).toHaveBeenCalledWith({
      enabled: false,
      use_ai_provider: false,
      max_heals_per_day: 20,
      min_quarantine_samples: 10,
    });
  });
  expect(screen.getByTestId('etch-effective-state').textContent).toBe('Disabled');
});

test('shows env override banner and locks controls when disabled via env', async () => {
  getAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    enabled: true,
    effective_enabled: false,
    env_override: 'disabled_by_env',
  });

  renderPage();

  expect(await screen.findByTestId('etch-env-override-banner')).toBeTruthy();
  const toggle = screen.getByTestId('etch-auto-heal-toggle') as HTMLButtonElement;
  expect(toggle.disabled).toBe(true);
  expect(toggle.getAttribute('aria-checked')).toBe('false');
});

test('formats last_cycle_at in UTC, uses OCSF metadata.log_source copy, and shows non-nanostore state honestly', async () => {
  getAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    ingest_configured: false,
  });

  renderPage();

  expect(await screen.findByTestId('etch-no-ingest-banner')).toBeTruthy();
  expect(screen.getByTestId('etch-effective-state').textContent).toBe(
    'Inactive (no nanostore ingest)',
  );
  expect(screen.getByTestId('etch-last-cycle-at').textContent).toContain('UTC');
  expect(screen.getByText(/metadata\.log_source/i)).toBeTruthy();
  expect(screen.queryByText(/source_type/i)).toBeNull();
});
