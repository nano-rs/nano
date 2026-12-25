// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { DetectionRule, FleetHealthSummary, ScheduleLagSummary } from '@/lib/api/types';
import { RulesOverview } from '@/components/rules/RulesOverview';

const mocks = vi.hoisted(() => ({
  rules: [] as DetectionRule[],
  fleetHealth: undefined as FleetHealthSummary | undefined,
  schedulingLag: undefined as ScheduleLagSummary | undefined,
  alertsTotal: 0,
  refetch: vi.fn(),
}));

vi.mock('@/hooks/use-api', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  const idle = () => ({ data: undefined, loading: false, error: null, refetch: vi.fn(), mutate: vi.fn() });
  const stubs: Record<string, unknown> = {};
  for (const key of Object.keys(actual)) {
    stubs[key] = typeof actual[key] === 'function' && key.startsWith('use') ? idle : actual[key];
  }
  return {
    ...stubs,
    useDetections: () => ({ data: mocks.rules, loading: false, error: null, refetch: mocks.refetch }),
    useDetectionStats: () => ({ data: {}, loading: false }),
    useTodayCounts: () => ({ data: {}, refetch: vi.fn() }),
    useAlertCounts: () => ({ data: { total: mocks.alertsTotal } }),
    useFleetHealth: () => ({ data: mocks.fleetHealth }),
    useSchedulingLag: () => ({ data: mocks.schedulingLag }),
  };
});

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: () => true,
    user: { id: 'u1', name: 'Analyst' },
  }),
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: { melod: false } }),
}));

vi.mock('@/contexts/pivt-page', () => ({
  definePivtAction: (x: unknown) => x,
  usePivtPage: () => {},
}));

vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));

import { Rules } from './Rules';

function makeRule(over: Partial<DetectionRule> & { id: string; name: string }): DetectionRule {
  return {
    query: 'class_uid=3002',
    severity: 'high',
    mode: 'alerting',
    detection_mode: 'scheduled',
    mitre_tactics: ['Credential Access'],
    mitre_techniques: ['T1110'],
    tags: [],
    created_at: '2026-10-01T00:00:00Z',
    updated_at: '2026-10-01T00:00:00Z',
    match_count: 3,
    ...over,
  };
}

let currentUrl = '';
function LocationProbe() {
  const loc = useLocation();
  currentUrl = `${loc.pathname}${loc.search}`;
  return <output data-testid="loc">{currentUrl}</output>;
}

function renderRules(initialUrl = '/rules') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initialUrl]}>
        <LocationProbe />
        <Routes>
          <Route path="/rules" element={<Rules />} />
          <Route path="*" element={<div />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  currentUrl = '';
  mocks.rules = [
    makeRule({
      id: 'r1',
      name: 'kerberoast_high',
      severity: 'high',
      mode: 'alerting',
      detection_mode: 'scheduled',
      mitre_tactics: ['Credential Access'],
      last_match_at: new Date(Date.now() - 5 * 60_000).toISOString(),
    }),
    makeRule({
      id: 'r2',
      name: 'quiet_low_rule',
      severity: 'low',
      mode: 'live',
      detection_mode: 'real-time',
      mitre_tactics: ['Execution'],
      last_match_at: undefined,
    }),
    makeRule({
      id: 'r3',
      name: 'draft_staging_rule',
      severity: 'critical',
      mode: 'staging',
      detection_mode: 'scheduled',
      mitre_tactics: ['Persistence'],
    }),
  ];
  mocks.fleetHealth = { total: 2, healthy: 1, slow: 0, errors: 1 };
  mocks.schedulingLag = {
    total: 2,
    behind_schedule: 1,
    max_lag_secs: 95,
    p95_lag_secs: 60,
    over_2x_interval: 0,
    behind_grace_secs: 30,
    degraded: false,
    worst: [{ rule_id: 'r1', rule_name: 'kerberoast_high', lag_secs: 95, interval_secs: 60, over_2x_interval: false }],
    measured_at: '2026-12-01T00:00:00Z',
  };
  mocks.alertsTotal = 14;
});

afterEach(cleanup);

describe('Rules URL filter sync and deslop polish (Wave 2B)', () => {
  it('reads sev, status, tactic, and q from URL searchParams and preserves ?ids compatibility', () => {
    renderRules('/rules?ids=r1,r2&sev=high&q=kerb');
    expect(screen.getByText('kerberoast_high')).toBeTruthy();
    expect(screen.queryByText('quiet_low_rule')).toBeNull();
    expect(screen.queryByText('draft_staging_rule')).toBeNull();
    expect((screen.getByLabelText('Search rules') as HTMLInputElement).value).toBe('kerb');

    // Clearing the search query updates the URL while keeping ?ids and ?sev intact.
    fireEvent.change(screen.getByLabelText('Search rules'), { target: { value: '' } });
    expect(currentUrl).toBe('/rules?ids=r1%2Cr2&sev=high');

    // Clicking Clear on the pivt ids filter drops only `ids` and keeps `sev=high`.
    fireEvent.click(screen.getByRole('button', { name: 'Show all rules' }));
    expect(currentUrl).toBe('/rules?sev=high');
  });

  it('writes severity, tactic, and search query filters back to URL searchParams', () => {
    renderRules('/rules');
    fireEvent.click(screen.getByRole('button', { name: 'Critical' }));
    expect(currentUrl).toBe('/rules?sev=critical');

    fireEvent.click(screen.getByRole('button', { name: 'Persistence' }));
    expect(currentUrl).toBe('/rules?sev=critical&tactic=Persistence');

    fireEvent.change(screen.getByLabelText('Search rules'), { target: { value: 'draft' } });
    expect(currentUrl).toBe('/rules?sev=critical&tactic=Persistence&q=draft');

    // Resetting back to defaults removes params cleanly.
    fireEvent.click(screen.getByRole('button', { name: 'All' }));
    fireEvent.click(screen.getByRole('button', { name: 'All tactics' }));
    fireEvent.change(screen.getByLabelText('Search rules'), { target: { value: '' } });
    expect(currentUrl).toBe('/rules');
  });

  it('renders deduplicated header + restored 4-card RulesOverview without pulsing dots or velocity trend noise', () => {
    const { container } = renderRules('/rules');
    expect(container.querySelector('[data-slot="page-header"]')).not.toBeNull();
    // No pulsing dots anywhere on Rules.
    expect(container.querySelector('.animate-pulse, .animate-ping')).toBeNull();
    // No velocity trend noise.
    expect(screen.queryByText(/24h velocity trend/i)).toBeNull();
    // Schedule lag testid is preserved inside Fleet health card.
    expect(screen.getByTestId('schedule-lag')).toBeTruthy();
    // Firing & need review counts are NOT duplicated in the page header.
    const header = container.querySelector('[data-slot="page-header"]') as HTMLElement;
    expect(within(header).queryByText(/firing/i)).toBeNull();
    expect(within(header).queryByText(/need review/i)).toBeNull();
    // All 4 overview cards render.
    expect(screen.getAllByText(/Detection fleet/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Firing now/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Needs review/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Fleet health/i).length).toBeGreaterThan(0);

    // Live/Alerting rows have no green status dot; staging row uses StatusText warning.
    const liveRow = screen.getByText('kerberoast_high').closest('tr')!;
    expect(liveRow.querySelector('[data-slot="status-text"]')).toBeNull();
    expect(liveRow.querySelector('[data-slot="severity-badge"][data-severity="high"]')).not.toBeNull();
  });

  it('RulesOverview compact variant (nano-desktop) keeps data-density="compact", no pulsing dots, and review callback', () => {
    const onReview = vi.fn();
    const { container, rerender } = render(
      <RulesOverview
        rules={[]}
        silentCount={0}
        alerts24h={0}
        fleetHealth={{ total: 2, healthy: 2, slow: 0, errors: 0 }}
        schedulingLag={{
          total: 2,
          behind_schedule: 0,
          max_lag_secs: 3,
          p95_lag_secs: 2,
          over_2x_interval: 0,
          behind_grace_secs: 30,
          degraded: false,
          worst: [],
          measured_at: '2026-12-01T00:00:00Z',
        }}
        onReviewSilent={onReview}
        compact
      />,
    );
    expect(container.querySelector('[data-density="compact"]')).not.toBeNull();
    expect(container.querySelector('.animate-pulse, .animate-ping')).toBeNull();
    expect(screen.getByTestId('schedule-lag')).toBeTruthy();

    rerender(
      <RulesOverview
        rules={mocks.rules}
        silentCount={2}
        alerts24h={7}
        onReviewSilent={onReview}
        compact
      />,
    );
    expect(container.querySelector('.animate-pulse, .animate-ping')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /Review/ }));
    expect(onReview).toHaveBeenCalledTimes(1);
  });
});
