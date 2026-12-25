// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import type { Alert as ApiAlert, AlertCounts } from '@/lib/api/types';

const mockApi = vi.hoisted(() => ({
  listAlertsPage: vi.fn(),
  getAlertCounts: vi.fn(),
  acknowledgeAlert: vi.fn(),
  closeAlert: vi.fn(),
  assignAlert: vi.fn(),
  bulkAlerts: vi.fn(),
}));

const mockState = vi.hoisted(() => ({
  capabilities: { cases: false, melod: false, notebooks: false, siemHealth: false },
  permissions: new Set([
    'alerts:view',
    'alerts:acknowledge',
    'alerts:close',
    'alerts:assign',
  ]),
}));

vi.mock('@/lib/api', () => ({ api: mockApi }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mockState.permissions.has(p),
    user: { id: 'u1', name: 'Dan Analyst', email: 'dan@example.com' },
  }),
}));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: mockState.capabilities }),
}));
vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: vi.fn() }),
}));
vi.mock('@/hooks/use-alert-assignees', () => ({
  useAlertAssignees: () => ({ users: [], loading: false, error: null, retry: vi.fn() }),
}));
vi.mock('@/contexts/pivt-page', () => ({
  definePivtAction: (spec: unknown) => spec,
  usePivtPage: vi.fn(),
}));

import { Alerts } from './Alerts';

afterEach(cleanup);

const SAMPLE_COUNTS: AlertCounts = {
  total: 12,
  new: 5,
  acknowledged: 4,
  closed: 3,
  by_severity: { critical: 2, high: 3, medium: 4, low: 3 },
};

const SAMPLE_ALERTS: ApiAlert[] = [
  {
    id: 'alrt_0001_crit',
    rule_id: 'rule_1',
    rule_name: 'ssh_brute_force',
    severity: 'critical',
    status: 'new',
    kind: 'detection',
    matched_event_count: 14,
    matched_events: [],
    created_at: new Date().toISOString(),
  } as ApiAlert,
  {
    id: 'alrt_0002_low',
    rule_id: 'rule_2',
    rule_name: 'dns_unusual_tld',
    severity: 'low',
    status: 'acknowledged',
    kind: 'detection',
    matched_event_count: 2,
    matched_events: [],
    created_at: new Date(Date.now() - 3600_000).toISOString(),
  } as ApiAlert,
];

function LocationProbe() {
  const loc = useLocation();
  return (
    <>
      <div data-testid="location-search">{loc.search}</div>
      <Link to="/alerts?severity=critical" data-testid="external-crit-link">
        External critical link
      </Link>
    </>
  );
}

function renderAlerts(initialEntry = '/alerts') {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <Routes>
        <Route
          path="/alerts"
          element={
            <>
              <Alerts />
              <LocationProbe />
            </>
          }
        />
        <Route path="/alerts/:id" element={<div data-testid="alert-detail-route" />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe('Alerts page (Wave 2A deslop)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockState.capabilities.cases = false;
    mockApi.listAlertsPage.mockResolvedValue({ alerts: SAMPLE_ALERTS, truncated: false });
    mockApi.getAlertCounts.mockResolvedValue(SAMPLE_COUNTS);
  });

  it('uses PageHeader + MetaRow, merges counts into status tabs, and removes KPI tiles & eye button', async () => {
    renderAlerts();

    await waitFor(() => {
      expect(screen.getAllByTestId('alert-row')).toHaveLength(2);
    });

    // PageHeader title without eyebrow or middle-dot separators
    const h1 = screen.getByRole('heading', { level: 1, name: 'Alerts' });
    expect(h1).toBeTruthy();
    expect(screen.queryByText('Detection')).toBeNull();
    expect(screen.getByTestId('alerts-shown-count').textContent).toBe('2 shown');

    // Status tabs show merged counts inline
    const statusFilter = screen.getByTestId('alerts-status-filter');
    expect(statusFilter.textContent).toContain('All12');
    expect(statusFilter.textContent).toContain('New5');
    expect(statusFilter.textContent).toContain('Acknowledged4');
    expect(statusFilter.textContent).toContain('Closed3');

    // Redundant Open eye button is gone; open-core triage actions remain accessible
    expect(screen.queryByTitle('Open')).toBeNull();
    expect(screen.getByRole('button', { name: 'Acknowledge' })).toBeTruthy();

    // Shared SeverityBadge & StatusText render sentence-case text (no CRIT/LOW all-caps)
    expect(screen.getByText('Critical')).toBeTruthy();
    expect(screen.getByText('Low')).toBeTruthy();
    expect(screen.queryByText('CRIT')).toBeNull();
    expect(screen.getByText('Acknowledged', { selector: 'td span' })).toBeTruthy();
  });

  it('syncs status, search, and sort changes bidirectionally with URL searchParams', async () => {
    renderAlerts('/alerts?utm=soc');

    await waitFor(() => {
      expect(screen.getAllByTestId('alert-row')).toHaveLength(2);
    });

    // Radix Tabs activates on mouseDown in jsdom
    const newTab = screen.getByRole('tab', { name: /New/i });
    fireEvent.mouseDown(newTab, { button: 0 });
    fireEvent.click(newTab);

    await waitFor(() => {
      expect(screen.getByTestId('location-search').textContent).toBe(
        '?utm=soc&status=new&range=24h',
      );
    });

    // Shared SortHeader toggles aria-sort and writes sort to URL
    fireEvent.click(screen.getByRole('button', { name: 'Sev' }));

    await waitFor(() => {
      const btn = screen.getByRole('button', { name: 'Sev' });
      expect(btn.closest('th')?.getAttribute('aria-sort')).toBe('descending');
      expect(screen.getByTestId('location-search').textContent).toBe(
        '?utm=soc&status=new&range=24h&sort=severity',
      );
    });

    // Second click flips to ascending (re-query after serverSort refetch remounts table)
    fireEvent.click(screen.getByRole('button', { name: 'Sev' }));
    await waitFor(() => {
      const btn = screen.getByRole('button', { name: 'Sev' });
      expect(btn.closest('th')?.getAttribute('aria-sort')).toBe('ascending');
      expect(screen.getByTestId('location-search').textContent).toBe(
        '?utm=soc&status=new&range=24h&sort=severity&dir=asc',
      );
    });
  });

  it('hydrates deep-linked URL filters and keeps ?status=new clean without overriding range=all', async () => {
    renderAlerts('/alerts?status=new&severity=high&q=ssh');

    await waitFor(() => {
      expect(mockApi.listAlertsPage).toHaveBeenCalledWith(
        expect.objectContaining({
          status: 'new',
          severity: 'high',
          q: 'ssh',
          created_after: undefined,
        }),
      );
    });

    expect((screen.getByTestId('alerts-search') as HTMLInputElement).value).toBe('ssh');
    expect(screen.getByTestId('location-search').textContent).toBe('?status=new&severity=high&q=ssh');
  });

  it('applies external in-app URL navigation without overwriting it with stale filters', async () => {
    renderAlerts('/alerts?status=new');

    await waitFor(() => {
      expect(screen.getAllByTestId('alert-row')).toHaveLength(2);
    });

    fireEvent.click(screen.getByTestId('external-crit-link'));

    await waitFor(() => {
      expect(screen.getByTestId('location-search').textContent).toBe('?severity=critical');
      expect(mockApi.listAlertsPage).toHaveBeenLastCalledWith(
        expect.objectContaining({
          status: undefined,
          severity: 'critical',
        }),
      );
    });
  });

  it('hides row action column and checkboxes when enterprise Cases mode is active', async () => {
    mockState.capabilities.cases = true;
    renderAlerts();

    await waitFor(() => {
      expect(screen.getAllByTestId('alert-row')).toHaveLength(2);
    });

    expect(screen.queryByRole('checkbox', { name: 'Select all' })).toBeNull();
    expect(screen.queryByTitle('Acknowledge')).toBeNull();
    expect(screen.queryByTitle('Close')).toBeNull();
    expect(screen.queryByTitle('Assign')).toBeNull();
  });
});
