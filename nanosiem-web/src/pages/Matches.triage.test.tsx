// @vitest-environment jsdom

// SPDX-License-Identifier: AGPL-3.0-or-later

// Matches page wiring: `?match=` / `?tab=` deep links, the exact alert_id
// join (with the uncapped alerts_total), selection that follows the visible
// (filtered) list, dataset-aware pivots, and refresh after triage.

import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { Matches } from './Matches';

const m = vi.hoisted(() => ({
  refetch: vi.fn(),
  hero: {} as Record<string, unknown>,
  list: {} as Record<string, unknown>,
  detail: {} as Record<string, unknown>,
  logic: vi.fn(),
}));

const matches = vi.hoisted(() => [
  { id: 'm1', detected_at: '2026-12-05T20:00:00Z', severity: 'high', status: 'open', event_count: 1, events: [{ 'src_endpoint.ip': '10.0.0.1' }] },
  { id: 'm2', detected_at: '2026-12-05T19:00:00Z', severity: 'high', status: 'open', event_count: 1, events: [{ 'src_endpoint.ip': '10.0.0.2' }], alert_id: 'alr_2' },
  { id: 'm3', detected_at: '2026-12-05T18:00:00Z', severity: 'high', status: 'open', event_count: 1, events: [{ 'src_endpoint.ip': '10.0.0.1' }] },
]);

vi.mock('@/hooks/use-api', () => ({
  useDetection: () => ({
    data: { id: 'r', name: 'risky', query: 'entity_type="ip" | where score_24h>50', dataset: 'risk', lookback_minutes: 15, severity: 'high', mode: 'live' },
  }),
  useDetectionMatches: () => ({
    data: { total: 3, matches, alerts_total: 412, hourly_today: Array(24).fill(1) },
    loading: false,
    error: null,
    refetch: m.refetch,
  }),
  useAlerts: () => ({ data: [{ id: 'alr_2', created_at: '2026-12-05T19:00:10Z', rule_name: 'risky' }] }),
  useDetectionStats: () => ({}),
  useTodayCounts: () => ({}),
  usePauseDetection: () => ({}),
  useResumeDetection: () => ({}),
  usePromoteDetection: () => ({}),
  useDemoteDetection: () => ({}),
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ hasPermission: () => true }) }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/hooks/useSchemaEntityMap', () => ({ useSchemaEntityMap: () => ({ schema: 'ocsf' }) }));
vi.mock('@/components/matches/MatchesHero', () => ({
  MatchesHero: (props: Record<string, unknown>) => {
    m.hero = props;
    return null;
  },
}));
vi.mock('@/components/matches/MatchesList', () => ({
  MatchesList: (props: Record<string, unknown>) => {
    m.list = props;
    return null;
  },
}));
vi.mock('@/components/matches/LogicTab', () => ({
  LogicTab: (props: Record<string, unknown>) => {
    m.logic(props);
    return <div>logic tab</div>;
  },
}));
vi.mock('@/components/matches/MatchesDetail', () => ({
  MatchesDetail: (props: { view: { id: string } | null; onOpenInSearch: (v: unknown) => void; linkedAlertId?: string }) => {
    m.detail = props as unknown as Record<string, unknown>;
    return (
      <div>
        <span data-testid="selected">{props.view?.id ?? 'none'}</span>
        <span data-testid="linked">{props.linkedAlertId ?? ''}</span>
        <button type="button" onClick={() => props.onOpenInSearch(props.view)}>open</button>
      </div>
    );
  },
}));

function Location() {
  const l = useLocation();
  return <output>{`${l.pathname}${l.search}${l.hash}`}</output>;
}

function renderPage(path = '/rules/r/matches') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/rules/:id/matches" element={<><Matches /><Location /></>} />
        <Route path="/search" element={<Location />} />
      </Routes>
    </MemoryRouter>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('Matches page', () => {
  it('selects the ?match= deep link and opens ?tab=logic', () => {
    renderPage('/rules/r/matches?match=m3');
    expect(screen.getByTestId('selected').textContent).toBe('m3');
    cleanup();
    renderPage('/rules/r/matches?tab=logic');
    expect(screen.getByText('logic tab')).toBeTruthy();
    expect(m.logic).toHaveBeenCalledWith(expect.objectContaining({ canEdit: true }));
  });

  it('writes the selection back to the URL', () => {
    renderPage();
    act(() => (m.list.onSelect as (id: string) => void)('m2'));
    expect(screen.getByRole('status').textContent).toBe('/rules/r/matches?match=m2');
    expect(screen.getByTestId('selected').textContent).toBe('m2');
  });

  it('joins alerts on alert_id and reports the uncapped total', () => {
    renderPage('/rules/r/matches?match=m2');
    expect(m.hero.alertsGenerated).toBe(412);
    expect(m.hero.hourlyToday).toHaveLength(24);
    expect([...(m.list.alertedMatchIds as Set<string>)]).toEqual(['m2']);
    expect(screen.getByTestId('linked').textContent).toBe('alr_2');
  });

  it('keeps the selection inside the visible filtered list', () => {
    renderPage('/rules/r/matches?match=m1');
    expect(screen.getByTestId('selected').textContent).toBe('m1');
    act(() => (m.list.onFilterChange as (f: string) => void)('alerts'));
    expect(screen.getByTestId('selected').textContent).toBe('m2');
    act(() => (m.list.onFilterChange as (f: string) => void)('all'));
    act(() => (m.hero.onSelectEntity as (id: string) => void)('10.0.0.1'));
    expect(m.list.entityFilter).toBe('10.0.0.1');
    expect(['m1', 'm3']).toContain(screen.getByTestId('selected').textContent);
  });

  it('keeps the rule dataset on Open in search', () => {
    renderPage('/rules/r/matches?match=m1');
    fireEvent.click(screen.getByRole('button', { name: 'open' }));
    const hash = screen.getByRole('status').textContent!.split('#')[1];
    expect(new URLSearchParams(hash).get('q')).toMatch(/^dataset=risk entity_type="ip" \| where score_24h>50 \| where \(src_endpoint\.ip="10\.0\.0\.1"/);
  });

  it('applies a triage change and refetches', () => {
    renderPage('/rules/r/matches?match=m1');
    act(() => (m.detail.onMatchMutated as (id: string, p: object) => void)('m1', { disposition: 'benign' }));
    expect(m.refetch).toHaveBeenCalled();
    expect(m.hero.dispositionRefreshKey).toBe(1);
    const views = m.list.views as Array<{ id: string; disposition: string }>;
    expect(views.find((v) => v.id === 'm1')?.disposition).toBe('benign');
    expect(m.detail.canEdit).toBe(true);
  });
});
