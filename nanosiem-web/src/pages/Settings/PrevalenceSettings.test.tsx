// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import type { PrevalenceSettingsResponse } from '@/lib/api/types';

const mock = vi.hoisted(() => ({
  query: {
    data: null as PrevalenceSettingsResponse | null,
    loading: false,
    error: null as Error | null,
    refetch: vi.fn(),
  },
  update: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/hooks/use-api', () => ({
  usePrevalenceSettings: () => mock.query,
  useUpdatePrevalenceSettings: () => ({ mutate: mock.update, loading: false }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mock.toast }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/components/ui/term', () => ({ Term: ({ children }: { children: unknown }) => children }));

import { PrevalenceSettings } from './PrevalenceSettings';

const defaultSettings = (): PrevalenceSettingsResponse => ({
  rarity_threshold: 3,
  enable_hash_tracking: true,
  enable_domain_tracking: true,
  enable_ip_tracking: true,
  retention_days: 30,
  cache_ttl_seconds: 60,
});

beforeEach(() => {
  vi.clearAllMocks();
  mock.query = { data: defaultSettings(), loading: false, error: null, refetch: vi.fn() };
  mock.update.mockResolvedValue(defaultSettings());
});
afterEach(cleanup);

test('renders nano/spool 30-day rolling baseline window and saves updated rarity threshold', async () => {
  render(<PrevalenceSettings />);
  expect(screen.getByTestId('prevalence-retention-days').textContent).toBe('30');
  expect(screen.getByText(/30 days on nano\/spool/i)).toBeTruthy();
  expect(screen.queryByText(/nanostore/i)).toBeNull();

  const input = screen.getByLabelText('Host count threshold');
  fireEvent.change(input, { target: { value: '7' } });
  fireEvent.click(screen.getByRole('button', { name: /Save changes/i }));

  await waitFor(() =>
    expect(mock.update).toHaveBeenCalledWith(
      expect.objectContaining({ rarity_threshold: 7 }),
    ),
  );
});
