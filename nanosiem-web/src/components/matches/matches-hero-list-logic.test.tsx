// @vitest-environment jsdom

// SPDX-License-Identifier: AGPL-3.0-or-later

// Hero: no unbounded today-matches fetch (uses `hourly_today`), UTC copy, live
// top-entity filter. List: aggregate rows, disposition badges, error state,
// entity filter, Load more. Logic tab: edit gating, dataset-aware Run in
// search, config strip, version deep links, version fetch errors.

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import type { DetectionMatch, DetectionRule } from '@/lib/api/types';
import { buildMatchView } from './helpers';
import { MatchesHero } from './MatchesHero';
import { MatchesList } from './MatchesList';
import { LogicTab } from './LogicTab';

const m = vi.hoisted(() => ({
  detectionMatches: vi.fn(),
  versions: { data: [] as unknown[], loading: false, error: null as unknown },
}));

vi.mock('@/hooks/use-api', () => ({
  useDetectionMatches: (...args: unknown[]) => {
    m.detectionMatches(...args);
    return { data: null };
  },
  useRuleDispositionStats: () => ({ data: null }),
  useRuleVersions: () => m.versions,
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));

function rule(overrides: Partial<DetectionRule> = {}): DetectionRule {
  return {
    id: 'rule_one',
    name: 'probe_rule',
    query: 'src_endpoint.ip=* | stats count by src_endpoint.ip',
    severity: 'high',
    mode: 'live',
    mitre_tactics: [],
    mitre_techniques: [],
    tags: [],
    created_at: '2026-11-06T00:00:00Z',
    updated_at: '2026-11-06T00:00:00Z',
    match_count: 0,
    ...overrides,
  };
}

function mv(id: string, events: Record<string, unknown>[], extra: Partial<DetectionMatch> = {}) {
  return buildMatchView({
    id,
    detected_at: '2026-12-05T20:41:53Z',
    severity: 'high',
    status: 'open',
    event_count: events.length,
    events,
    ...extra,
  });
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  m.versions = { data: [], loading: false, error: null };
});

describe('MatchesHero', () => {
  const views = [
    mv('a', [{ 'src_endpoint.ip': '10.0.0.1', 'dst_endpoint.ip': '10.0.0.9' }]),
    mv('b', [{ 'src_endpoint.ip': '10.0.0.1' }]),
    mv('c', [{ _match_kind: 'aggregate', source_ips: ['1.1.1.1', '2.2.2.2'], 'actor.user.name': 'eve' }]),
  ];

  function renderHero(props: Partial<React.ComponentProps<typeof MatchesHero>> = {}) {
    return render(
      <MemoryRouter>
        <MatchesHero
          rule={rule()}
          views={views}
          totalMatches={250}
          alertsGenerated={2}
          activity28d={Array(28).fill(0)}
          onTogglePause={vi.fn()}
          onToggleAlerting={vi.fn()}
          canEdit={false}
          canManageLifecycle={false}
          lifecyclePending={false}
          {...props}
        />
      </MemoryRouter>,
    );
  }

  it('does not fetch today\'s matches; reads hourly_today', () => {
    const hourly = Array(24).fill(0);
    hourly[3] = 5;
    hourly[20] = 7;
    renderHero({ hourlyToday: hourly });
    expect(m.detectionMatches).not.toHaveBeenCalled();
    expect(screen.getByText('12')).toBeTruthy();
    expect(screen.getByText('today (UTC)')).toBeTruthy();
    expect(screen.queryByText('last 24h')).toBeNull();
    expect(screen.getByText('23:00')).toBeTruthy();
    expect(screen.queryByText('now')).toBeNull();
  });

  it('counts IPs across src, dst and aggregate lists; full last-match stamp', () => {
    renderHero();
    const row = screen.getByText('Unique IPs').parentElement as HTMLElement;
    expect(row.textContent).toContain('4');
    expect(screen.getByText('2026-12-05 20:41 UTC').getAttribute('title')).toBe('2026-12-05T20:41:53.000Z');
  });

  it('scopes top entities to the loaded matches and filters on click', () => {
    const onSelectEntity = vi.fn();
    renderHero({ onSelectEntity, activeEntityId: '10.0.0.1' });
    expect(screen.getByText(/in latest 3/)).toBeTruthy();
    const top = screen.getByRole('button', { name: /10\.0\.0\.1/ });
    expect(top.getAttribute('aria-pressed')).toBe('true');
    fireEvent.click(screen.getByRole('button', { name: /eve/ }));
    expect(onSelectEntity).toHaveBeenCalledWith('eve');
  });
});

describe('MatchesList', () => {
  function renderList(props: Partial<React.ComponentProps<typeof MatchesList>> = {}) {
    return render(
      <MatchesList
        views={[]}
        selectedId={null}
        onSelect={vi.fn()}
        filter="all"
        onFilterChange={vi.fn()}
        alertedMatchIds={new Set()}
        loading={false}
        {...props}
      />,
    );
  }

  it('renders a one-row aggregate with its summary, span and disposition', () => {
    const v = mv('agg', [{
      _match_kind: 'aggregate',
      'src_endpoint.ip': '193.47.62.31',
      _match_event_label: 'probe /.git/config',
      first_seen: '2026-12-05T20:00:00Z',
      last_seen: '2026-12-05T20:14:00Z',
    }], { disposition: 'false_positive' });
    renderList({ views: [v] });
    expect(screen.getByText('probe /.git/config')).toBeTruthy();
    expect(screen.getByText('14.0m')).toBeTruthy();
    expect(screen.getByTitle('False positive').textContent).toBe('FP');
  });

  it('shows the matched total with a truncation marker', () => {
    const events = [{ 'src_endpoint.ip': '10.0.0.1' }, { 'src_endpoint.ip': '10.0.0.2' }];
    renderList({ views: [mv('x', events, { event_count: 5000, events_truncated: true })] });
    expect(screen.getByText('5,000+')).toBeTruthy();
  });

  it('shows the request error instead of "No matches"', () => {
    renderList({ error: 'HTTP 500' });
    expect(screen.getByRole('alert').textContent).toContain('Matches could not be loaded');
    expect(screen.queryByText('No matches to show')).toBeNull();
  });

  it('uses ? for an unresolved entity glyph', () => {
    renderList({ views: [mv('u', [{ _match_kind: 'aggregate', n: 1 }])] });
    expect(screen.getByText('?')).toBeTruthy();
  });

  it('filters by entity and loads more', () => {
    const onClear = vi.fn();
    const onLoadMore = vi.fn();
    renderList({
      views: [mv('a', [{ 'src_endpoint.ip': '10.0.0.1' }]), mv('b', [{ 'src_endpoint.ip': '10.0.0.2' }])],
      entityFilter: '10.0.0.2',
      onClearEntityFilter: onClear,
      hasMore: true,
      onLoadMore,
      totalMatches: 900,
    });
    expect(screen.getByText('1 matches')).toBeTruthy();
    expect(screen.getByText('2 of 900 loaded')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Clear entity filter' }));
    expect(onClear).toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
    expect(onLoadMore).toHaveBeenCalled();
  });
});

describe('LogicTab', () => {
  function Location() {
    const l = useLocation();
    return <output>{`${l.pathname}${l.search}${l.hash}`}</output>;
  }
  function renderLogic(r: DetectionRule, canEdit = true) {
    return render(
      <MemoryRouter initialEntries={['/rules/rule_one/matches']}>
        <Routes>
          <Route path="/rules/:id/matches" element={<LogicTab rule={r} canEdit={canEdit} />} />
          <Route path="*" element={<Location />} />
        </Routes>
      </MemoryRouter>,
    );
  }

  it('gates Edit on permission and archive state', () => {
    renderLogic(rule(), false);
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
    cleanup();
    renderLogic(rule({ archived: true }), true);
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
    cleanup();
    renderLogic(rule(), true);
    expect(screen.getByRole('button', { name: 'Edit' })).toBeTruthy();
  });

  it('runs a non-logs rule on its dataset', () => {
    renderLogic(rule({ dataset: 'risk', query: 'entity_type="user"' }));
    fireEvent.click(screen.getByRole('button', { name: /Run in search/ }));
    const hash = screen.getByRole('status').textContent!.split('#')[1];
    expect(new URLSearchParams(hash).get('q')).toBe('dataset=risk entity_type="user"');
  });

  it('shows the rule config strip', () => {
    renderLogic(rule({ dataset: 'logs', alert_mode: 'per_event', schedule_cron: '*/5 * * * *', lookback_minutes: 15 }));
    const strip = screen.getByTestId('rule-config-strip');
    expect(strip.textContent).toContain('dataset: logs');
    expect(strip.textContent).toContain('alert mode: per event');
    expect(strip.textContent).toContain('schedule: */5 * * * *');
    expect(strip.textContent).toContain('lookback: 15m');
    expect(strip.textContent).toContain('last run: never');
  });

  it('links a version row to the editor with ?version=', () => {
    m.versions = {
      data: [{ id: 41, version_number: 3, created_at: '2026-12-01T00:00:00Z', is_active: true }],
      loading: false,
      error: null,
    };
    renderLogic(rule());
    fireEvent.click(screen.getByRole('button', { name: /v3/ }));
    expect(screen.getByRole('status').textContent).toBe('/rules/editor/rule_one?version=41');
  });

  it('does not claim "No prior versions" when the fetch failed', () => {
    m.versions = { data: null as unknown as unknown[], loading: false, error: { message: 'HTTP 500' } };
    renderLogic(rule());
    expect(screen.getByText('Version history could not be loaded.')).toBeTruthy();
    expect(screen.queryByText(/No prior versions/)).toBeNull();
  });
});
