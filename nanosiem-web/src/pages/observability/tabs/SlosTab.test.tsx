// @vitest-environment jsdom
import { afterEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { SlosTab } from './SlosTab';

const { listSlos, deleteSlo, perms } = vi.hoisted(() => ({
  listSlos: vi.fn(),
  deleteSlo: vi.fn(),
  perms: { allowManage: true },
}));
vi.mock('@/lib/api', () => ({
  api: { observability: { listSlos, deleteSlo } },
  ApiClientError: class extends Error {},
}));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: (p: string) => (p === 'settings:system' ? perms.allowManage : true) }),
}));
vi.mock('@/components/observability/SloEditorDialog', () => ({ SloEditorDialog: () => null }));
vi.mock('@/components/ui/confirm-dialog', () => ({
  ConfirmDialog: ({ open, onConfirm }: { open: boolean; onConfirm: () => void }) =>
    open ? <button onClick={onConfirm}>Confirm Delete</button> : null,
}));
vi.mock('@/components/observability/charts', () => ({ BudgetBar: () => null }));
afterEach(() => { cleanup(); vi.clearAllMocks(); perms.allowManage = true; });

it('shows partial coverage without fabricated attainment or burning budget', async () => {
  listSlos.mockResolvedValue({ slos: [{ id: 'slo_partial', name: 'Checkout objective', service: 'checkout', sli_kind: 'availability', target: 0.99,
    window_days: 7, current: null, budget_remaining_pct: null, burn_rate: null, status: 'partial' }] });
  render(<SlosTab onOpenService={vi.fn()} onOpenTrace={vi.fn()} timeRange={{ type: 'preset', preset: 'Last 1 hour' }} apiTimeRange={{start:"2026-10-15T00:00:00Z",end:"2026-10-15T01:00:00Z"}} />);
  expect(await screen.findByText('Partial')).toBeTruthy();
  expect(screen.getAllByText('–')).toHaveLength(4);
  expect(screen.queryByText(/burning budget/)).toBeNull();
  expect(screen.queryByText('Healthy')).toBeNull();
});

it('surfaces delete failures in an error banner and gates mutations on settings:system', async () => {
  listSlos.mockResolvedValue({
    slos: [{
      id: 'slo_1', name: 'Checkout objective', service: 'checkout', sli_kind: 'availability',
      target: 0.99, window_days: 7, current: 0.995, budget_remaining_pct: 50, burn_rate: 0.5, status: 'ok',
    }],
  });
  deleteSlo.mockRejectedValue(new Error('403 Forbidden'));
  render(<SlosTab onOpenService={vi.fn()} onOpenTrace={vi.fn()} timeRange={{ type: 'preset', preset: 'Last 1 hour' }} apiTimeRange={{ start: '2026-10-15T00:00:00Z', end: '2026-10-15T01:00:00Z' }} />);
  fireEvent.click(await screen.findByRole('button', { name: 'Delete' }));
  fireEvent.click(screen.getByRole('button', { name: 'Confirm Delete' }));
  expect(await screen.findByText('403 Forbidden')).toBeTruthy();

  cleanup();
  perms.allowManage = false;
  render(<SlosTab onOpenService={vi.fn()} onOpenTrace={vi.fn()} timeRange={{ type: 'preset', preset: 'Last 1 hour' }} apiTimeRange={{ start: '2026-10-15T00:00:00Z', end: '2026-10-15T01:00:00Z' }} />);
  expect(await screen.findByText('Checkout objective')).toBeTruthy();
  expect(screen.queryByRole('button', { name: /New SLO/i })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
});
