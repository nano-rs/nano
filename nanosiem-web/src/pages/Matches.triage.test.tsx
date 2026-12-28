// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

// NAN-6164: Rule Matches page tests covering matched state, never-matched state,
// Mostly-from entity filter chips, single-open inline accordion, dataset-aware
// Open in search, and enterprise vs open-core Add to case gating.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import type { Alert, DetectionMatch, DetectionRule } from '@/lib/api/types';
import { Matches } from './Matches';

const nowIso = new Date().toISOString();

const state = vi.hoisted(() => ({
  matches: [] as DetectionMatch[],
  total: 0,
  alerts: [] as Alert[],
  stats: {} as Record<string, Array<{ date: string; match_count: number }>>,
  todayCounts: {} as Record<string, number>,
  capabilities: { cases: true },
  rule: null as DetectionRule | null,
}));

const SAMPLE_RULE: DetectionRule = {
  id: 'r',
  name: 'cloudtrail_access_denied_burst',
  description: 'Someone is being refused across many different AWS actions in a short time.',
  query:
    'metadata.log_source="aws_cloudtrail" status_id=2\n| stats count() as denied_count, dc(api.operation) as unique_actions by actor.user.name\n| where denied_count > 30 and unique_actions > 5',
  severity: 'medium',
  mode: 'alerting',
  schedule_cron: '*/5 * * * *',
  author: 'dlussier',
  lookback_minutes: 15,
  mitre_tactics: [],
  mitre_techniques: [],
  tags: [],
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-20T00:00:00Z',
  match_count: 3,
};

const SAMPLE_MATCHES: DetectionMatch[] = [
  {
    id: 'm1',
    detected_at: '2026-12-24T17:05:00Z',
    severity: 'medium',
    status: 'open',
    event_count: 47,
    events: [
      {
        _match_kind: 'aggregate',
        'actor.user.name': 'ec2-prod-web-04',
        'src_endpoint.ip': '105.112.24.18',
        denied_count: 47,
        unique_actions: 12,
        errorCode: 'AccessDenied',
      },
    ],
    alert_id: 'alr_1',
  },
  {
    id: 'm2',
    detected_at: '2026-12-24T17:00:00Z',
    severity: 'medium',
    status: 'open',
    event_count: 33,
    events: [
      {
        _match_kind: 'aggregate',
        'actor.user.name': 'srv-auth-03',
        'src_endpoint.ip': '10.0.0.2',
        denied_count: 33,
        unique_actions: 7,
      },
    ],
  },
  {
    id: 'm3',
    detected_at: '2026-12-24T16:55:00Z',
    severity: 'medium',
    status: 'open',
    event_count: 41,
    events: [
      {
        _match_kind: 'aggregate',
        'actor.user.name': 'ec2-prod-web-04',
        'src_endpoint.ip': '105.112.24.18',
        denied_count: 41,
        unique_actions: 11,
      },
    ],
  },
];

const SAMPLE_ALERTS: Alert[] = [
  {
    id: 'alr_1',
    rule_id: 'r',
    rule_name: 'cloudtrail_access_denied_burst',
    severity: 'medium',
    status: 'new',
    matched_events: [],
    created_at: nowIso,
  },
  {
    id: 'alr_closed_fp',
    rule_id: 'r',
    rule_name: 'cloudtrail_access_denied_burst',
    severity: 'medium',
    status: 'closed',
    disposition: 'false_positive',
    matched_events: [],
    created_at: nowIso,
  },
  {
    id: 'alr_closed_tp',
    rule_id: 'r',
    rule_name: 'cloudtrail_access_denied_burst',
    severity: 'medium',
    status: 'closed',
    disposition: 'true_positive',
    matched_events: [],
    created_at: nowIso,
  },
];

vi.mock('@/hooks/use-api', () => ({
  useDetection: () => ({ data: state.rule, loading: false, error: null, refetch: vi.fn() }),
  useDetectionMatches: () => ({
    data: { total: state.total, matches: state.matches },
    loading: false,
    error: null,
  }),
  useAlerts: () => ({ data: state.alerts }),
  useDetectionStats: () => ({ data: state.stats }),
  useTodayCounts: () => ({ data: state.todayCounts }),
  useRuleDispositionStats: () => ({ data: null }),
  usePauseDetection: () => ({ mutate: vi.fn(), loading: false }),
  useResumeDetection: () => ({ mutate: vi.fn(), loading: false }),
  usePromoteDetection: () => ({ mutate: vi.fn(), loading: false }),
  useDemoteDetection: () => ({ mutate: vi.fn(), loading: false }),
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ hasPermission: () => true }) }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: state.capabilities }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/hooks/useSchemaEntityMap', () => ({
  useSchemaEntityMap: () => ({ schema: 'ocsf', resolveEntityType: () => undefined }),
}));
vi.mock('@/contexts/pivt-page', () => ({
  definePivtAction: (spec: unknown) => spec,
  usePivtPage: vi.fn(),
}));
vi.mock('@/lib/api', () => ({
  api: {
    getDetectionMatches: vi.fn(),
    listCases: vi.fn().mockResolvedValue({ cases: [] }),
    addAlertToCase: vi.fn(),
    createCase: vi.fn(),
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
        <Route
          path="/rules/:id/matches"
          element={
            <>
              <Matches />
              <Location />
            </>
          }
        />
        <Route path="/search" element={<Location />} />
        <Route path="/rules/editor/:id" element={<Location />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  state.rule = SAMPLE_RULE;
  state.matches = SAMPLE_MATCHES;
  state.total = 3;
  state.alerts = SAMPLE_ALERTS;
  state.todayCounts = { r: 3 };
  state.stats = {};
  state.capabilities = { cases: true };
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('Matches page redesign (NAN-6164)', () => {
  it('renders open stats, 28d chart, inline Logic, Mostly from chips, and single-open accordion', async () => {
    renderPage();

    expect(
      screen.getByRole('heading', { level: 1, name: 'cloudtrail_access_denied_burst' }),
    ).toBeTruthy();
    expect(screen.getByText('Alerting')).toBeTruthy();
    expect(screen.getByText('Runs every 5 minutes')).toBeTruthy();
    expect(screen.getByText('dlussier')).toBeTruthy();

    // Open stats & 28d bar chart present, no tabs or old MTTD / Unique IPs clutter.
    expect(screen.getByTestId('matches-stats-strip')).toBeTruthy();
    expect(screen.getByTestId('matches-28d-chart')).toBeTruthy();
    expect(screen.getByTestId('matches-fp-count').textContent).toBe('1');
    expect(screen.getByText('Of 2 alerts closed')).toBeTruthy();
    expect(screen.queryByRole('tablist')).toBeNull();
    expect(screen.queryByText(/mean time to detect/i)).toBeNull();

    // Logic is inline on the page.
    expect(screen.getByRole('heading', { level: 2, name: 'Logic' })).toBeTruthy();
    expect(screen.getByTestId('rule-logic-block').textContent).toContain('aws_cloudtrail');

    // Mostly from chips filter and clear on second click.
    const mostly = screen.getByTestId('matches-mostly-from');
    const ec2Chip = within(mostly).getByRole('button', { name: /ec2-prod-web-04/i });
    expect(ec2Chip.textContent).toContain('2');
    fireEvent.click(ec2Chip);
    expect(screen.getAllByTestId('match-row')).toHaveLength(2);
    fireEvent.click(ec2Chip);
    expect(screen.getAllByTestId('match-row')).toHaveLength(3);

    // Single-open accordion: opening row 1 shows facts + Open in search + Add to case; opening row 2 closes row 1.
    const rows = screen.getAllByTestId('match-row');
    expect(rows[0].textContent).toContain('Alert raised');
    fireEvent.click(rows[0].querySelector('button')!);
    expect(screen.getAllByTestId('match-row-detail')).toHaveLength(1);
    expect(screen.getByTestId('match-row-detail').textContent).toContain('105.112.24.18');
    expect(screen.getByTestId('match-row-detail').textContent).toContain('AccessDenied');
    expect(screen.getByTestId('add-to-case')).toBeTruthy();

    fireEvent.click(rows[1].querySelector('button')!);
    expect(screen.getAllByTestId('match-row-detail')).toHaveLength(1);
    expect(screen.getByTestId('match-row-detail').textContent).toContain('10.0.0.2');
  });

  it('omits stats and chart in never-matched state and offers Test on past data', () => {
    state.matches = [];
    state.total = 0;
    state.alerts = [];
    state.todayCounts = { r: 0 };
    state.rule = { ...SAMPLE_RULE, mode: 'live', author: undefined };

    renderPage();

    expect(screen.getByText('Live, not alerting')).toBeTruthy();
    expect(screen.getByText('No owner')).toBeTruthy();
    expect(screen.queryByTestId('matches-stats-strip')).toBeNull();
    expect(screen.queryByTestId('matches-28d-chart')).toBeNull();

    // Logic still rendered inline.
    expect(screen.getByTestId('rule-logic-block')).toBeTruthy();

    // Never matched callout with primary Test on past data link.
    const empty = screen.getByTestId('matches-never-matched');
    expect(empty.textContent).toContain('This rule has never matched');
    const testLink = within(empty).getByRole('link', { name: 'Test on past data' });
    expect(testLink.getAttribute('href')).toBe('/rules/editor/r?test=1');
  });

  it('hides Add to case in open-core builds and preserves dataset on Open in search', async () => {
    state.capabilities = { cases: false };
    state.rule = {
      ...SAMPLE_RULE,
      dataset: 'risk',
      query: 'entity_type="ip" | where score_24h>50',
    };
    state.matches = [
      {
        id: 'm_risk',
        detected_at: '2026-12-24T20:00:00Z',
        severity: 'high',
        status: 'open',
        event_count: 1,
        events: [{ 'src_endpoint.ip': '10.0.0.1' }],
        alert_id: 'alr_1',
      },
    ];
    state.total = 1;

    renderPage('/rules/r/matches?match=m_risk');

    expect(screen.queryByTestId('add-to-case')).toBeNull();
    expect(screen.queryByTestId('match-add-to-case')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Open in search' }));
    await waitFor(() => {
      const hash = screen.getByRole('status').textContent!.split('#')[1];
      expect(new URLSearchParams(hash).get('q')).toMatch(
        /^dataset=risk entity_type="ip" \| where score_24h>50 \| where \(src_endpoint\.ip="10\.0\.0\.1"/,
      );
    });
  });

  it('copies rule ID from the overflow menu without showing a raw ID header badge', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });

    renderPage();

    expect(screen.queryByText(/^id:/i)).toBeNull();
    const moreBtn = screen.getByRole('button', { name: 'More actions' });
    fireEvent.pointerDown(moreBtn);
    fireEvent.click(moreBtn);
    await waitFor(() => {
      expect(screen.getByRole('menuitem', { name: 'Copy rule ID' })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole('menuitem', { name: 'Copy rule ID' }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith('r');
    });
  });
});
