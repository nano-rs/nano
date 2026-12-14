// @vitest-environment jsdom

// SPDX-License-Identifier: AGPL-3.0-or-later

// Matches detail pane: the unresolved "unknown" subject never reaches
// /api/search, network entities show network context (not directory fields),
// the linked alert is a link, triage controls call the match APIs, and the
// rule-conditions card fails visibly instead of spinning.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import type { DetectionMatch, RulePredicatesResponse } from '@/lib/api/types';
import { buildMatchView } from './helpers';
import { EventTimelineDensity, MatchesDetail, RuleConditionsCard } from './MatchesDetail';
import { entitySearchQuery } from './entity-query';

const m = vi.hoisted(() => ({
  search: vi.fn(),
  identity: vi.fn(),
  mark: vi.fn(),
  unmark: vi.fn(),
  dispose: vi.fn(),
  toast: vi.fn(),
  predicates: { data: null as unknown, loading: false, error: null as unknown },
}));

vi.mock('@/lib/api', () => ({ api: { search: m.search } }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: m.toast }) }));
vi.mock('@/hooks/use-api', () => ({
  useIdentityUserLookup: (id: string | null) => {
    m.identity(id);
    return { data: null, loading: false };
  },
  useRulePredicates: () => m.predicates,
  useMarkMatchReviewed: () => ({ mutate: m.mark, loading: false }),
  useUnmarkMatchReviewed: () => ({ mutate: m.unmark, loading: false }),
  useSetMatchDisposition: () => ({ mutate: m.dispose, loading: false }),
}));
vi.mock('@/hooks/useSchemaFieldMap', async () => {
  const { schemaFieldMap } = await import('@/lib/schema-fields');
  return {
    useSchemaFieldMap: () => ({
      ...schemaFieldMap('ocsf'),
      profile: 'ocsf',
      ready: true,
      unresolved: false,
      error: false,
      unresolvedReason: null,
      retry: () => {},
      guard: <A extends unknown[]>(fn: (...a: A) => void) => fn,
    }),
  };
});

function view(events: Record<string, unknown>[], extra: Partial<DetectionMatch> = {}) {
  return buildMatchView({
    id: 'match_1',
    detected_at: '2026-12-05T20:41:53Z',
    severity: 'high',
    status: 'open',
    event_count: events.length,
    events,
    ...extra,
  });
}

function renderDetail(props: Partial<React.ComponentProps<typeof MatchesDetail>> = {}) {
  return render(
    <MemoryRouter>
      <MatchesDetail
        view={view([{ 'src_endpoint.ip': '193.47.62.31', timestamp: '2026-12-05T20:40:00Z' }])}
        alertGenerated={false}
        onOpenInSearch={() => {}}
        ruleId="rule_1"
        {...props}
      />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  m.search.mockResolvedValue({ total_count: 42, results: [] });
  m.predicates = { data: null, loading: false, error: null };
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('entity queries', () => {
  it('never queries the unresolved placeholder', async () => {
    const v = view([{ _match_kind: 'aggregate', denied_ops: 170, first_seen: 1796499015613, last_seen: 1796499871607 }]);
    expect(v.entity).toMatchObject({ id: 'unknown', type: 'other' });
    expect(entitySearchQuery(v.entity, 'ocsf')).toBeNull();
    renderDetail({ view: v });
    expect(screen.getByText('Unresolved entity')).toBeTruthy();
    expect(screen.getByText('No entity to query recent activity for.')).toBeTruthy();
    expect(screen.queryByText('Department')).toBeNull();
    await new Promise((r) => setTimeout(r, 0));
    expect(m.search).not.toHaveBeenCalled();
    expect(m.identity).not.toHaveBeenCalledWith('unknown');
  });

  it('includes OCSF email / uid identities and an OCSF-aware ARN', () => {
    const q = entitySearchQuery({ id: 'a', label: 'a', raw: 'dev@example.org', type: 'user' }, 'ocsf')!;
    for (const col of ['actor.user.name', 'user.name', 'actor.user.email_addr', 'user.email_addr', 'actor.user.uid', 'user.uid']) {
      expect(q).toContain(`${col}="dev@example.org"`);
    }
    const arn = 'arn:aws:iam::1:role/Deploy';
    expect(entitySearchQuery({ id: arn, label: 'Deploy', raw: arn, type: 'role' }, 'ocsf'))
      .toBe(`(actor.user.uid="${arn}" OR actor.user.name="${arn}")`);
    expect(entitySearchQuery({ id: arn, label: 'Deploy', raw: arn, type: 'role' }, 'udm'))
      .toBe(`user_identity.arn="${arn}"`);
  });
});

describe('entity context', () => {
  it('an IP shows network context, not directory fields', async () => {
    renderDetail({
      view: view([{
        'src_endpoint.ip': '193.47.62.31',
        'src_endpoint.location.country': 'NL',
        'src_endpoint.autonomous_system.name': 'AS-EXAMPLE',
        timestamp: '2026-12-05T20:40:00Z',
      }]),
    });
    expect(screen.queryByText('Department')).toBeNull();
    expect(screen.queryByText('MFA enabled')).toBeNull();
    expect(screen.queryByText('Other matches (7d)')).toBeNull();
    expect(screen.getByText('Country')).toBeTruthy();
    expect(screen.getAllByText('NL').length).toBeGreaterThan(0);
    expect(screen.getByText('ASN')).toBeTruthy();
    expect(screen.getByText('Event window')).toBeTruthy();
    expect(screen.getByText('Events (7d)')).toBeTruthy();
    await waitFor(() => expect(screen.getByText('42')).toBeTruthy());
    expect(m.identity).not.toHaveBeenCalledWith('193.47.62.31');

    const queries = m.search.mock.calls.map((c) => c[0]);
    expect(queries.some((q) => q.query === '(src_endpoint.ip="193.47.62.31" OR dst_endpoint.ip="193.47.62.31")')).toBe(true);
    const recent = queries.find((q) => q.query.includes('| head 10'));
    expect(recent).toBeTruthy();
    expect(recent.table_view).toBeUndefined();
  });

  it('a role looks up the directory and shows Department / MFA', () => {
    renderDetail({ view: view([{ _match_entity: 'deploy-role', _match_entity_type: 'role' }]) });
    expect(m.identity).toHaveBeenCalledWith('deploy-role');
    expect(screen.getByText('Department')).toBeTruthy();
    expect(screen.getByText('MFA enabled')).toBeTruthy();
  });

  it('recent activity rows open Search on the entity', async () => {
    m.search.mockResolvedValue({
      total_count: 1,
      results: [{ id: 'e1', timestamp: '2026-12-05T20:00:00Z', 'metadata.log_source': 'aws_cloudtrail' }],
    });
    renderDetail();
    expect(await screen.findByText('aws_cloudtrail')).toBeTruthy();
    expect(screen.queryByText(/No other matches/)).toBeNull();
  });
});

describe('linked alert and triage', () => {
  it('links the generated alert', () => {
    renderDetail({ alertGenerated: true, linkedAlertId: 'alr_123', linkedAlertTitle: 'probe rule' });
    const link = screen.getByRole('link', { name: /alr_123/ });
    expect(link.getAttribute('href')).toBe('/alerts/alr_123');
  });

  it('falls back to the backend alert_id join', () => {
    renderDetail({
      alertGenerated: true,
      view: view([{ 'src_endpoint.ip': '10.0.0.1' }], { alert_id: 'alr_9' }),
    });
    expect(screen.getByRole('link', { name: /alr_9/ }).getAttribute('href')).toBe('/alerts/alr_9');
  });

  it('hides triage controls without edit permission', () => {
    renderDetail();
    expect(screen.queryByRole('button', { name: 'Mark reviewed' })).toBeNull();
    expect(screen.queryByLabelText('Disposition')).toBeNull();
    expect(screen.getByText('Unclassified')).toBeTruthy();
  });

  it('review and disposition call the match APIs and report the change', async () => {
    m.mark.mockResolvedValue({ reviewed: true, reviewed_at: '2026-12-05T21:00:00Z' });
    m.dispose.mockResolvedValue({ disposition: 'false_positive' });
    const onMatchMutated = vi.fn();
    renderDetail({ canEdit: true, onMatchMutated });

    fireEvent.click(screen.getByRole('button', { name: 'Mark reviewed' }));
    await waitFor(() => expect(m.mark).toHaveBeenCalledWith('match_1'));
    await waitFor(() => expect(onMatchMutated).toHaveBeenCalledWith('match_1', expect.objectContaining({ reviewed: true })));
    expect(await screen.findByRole('button', { name: 'Reviewed' })).toBeTruthy();

    fireEvent.change(screen.getByLabelText('Disposition'), { target: { value: 'false_positive' } });
    await waitFor(() => expect(m.dispose).toHaveBeenCalledWith({ id: 'match_1', disposition: 'false_positive' }));
    await waitFor(() => expect(onMatchMutated).toHaveBeenCalledWith('match_1', { disposition: 'false_positive' }));
    expect(m.toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Disposition: False positive' }));
  });

  it('unmarks a reviewed match', async () => {
    m.unmark.mockResolvedValue({ reviewed: false });
    renderDetail({ canEdit: true, view: view([{ 'src_endpoint.ip': '10.0.0.1' }], { reviewed: true }) });
    fireEvent.click(screen.getByRole('button', { name: 'Reviewed' }));
    await waitFor(() => expect(m.unmark).toHaveBeenCalledWith('match_1'));
  });

  it('a backcheck match shows Backcheck instead of a latency pill', () => {
    renderDetail({ view: view([{ 'src_endpoint.ip': '10.0.0.1', timestamp: '2026-12-05T18:00:00Z', _nano_late_arrival_backcheck: true }]) });
    expect(screen.getAllByText('Backcheck').length).toBeGreaterThan(0);
    expect(screen.queryByText(/^MTTD/)).toBeNull();
  });
});

describe('rule conditions card', () => {
  const parsed = (n: number, depths: number[] = []): RulePredicatesResponse => ({
    raw_query: 'q',
    parsed: true,
    predicates: Array.from({ length: n }, (_, i) => ({
      kind: 'field_filter' as const,
      field: `f${i}`,
      operator: '=',
      value: `v${i}`,
      negated: false,
      connector: i === 0 ? null : 'AND',
      group_depth: depths[i],
    })),
    pipe_stages: [{ command: 'stats', args: 'count by f0' }],
  });

  it('shows a fallback on a failed fetch instead of spinning', () => {
    render(<RuleConditionsCard data={null} loading={false} error={{ message: 'HTTP 403' }} />);
    expect(screen.getByText(/could not be loaded: HTTP 403/)).toBeTruthy();
    expect(screen.queryByText('Loading conditions…')).toBeNull();
  });

  it('still shows loading while the fetch runs', () => {
    render(<RuleConditionsCard data={null} loading />);
    expect(screen.getByText('Loading conditions…')).toBeTruthy();
  });

  it('indents grouped predicates', () => {
    const { container } = render(<RuleConditionsCard data={parsed(3, [1, 1, 0])} />);
    const rows = container.querySelectorAll('[data-group-depth]');
    expect(rows[0].getAttribute('data-group-depth')).toBe('1');
    expect((rows[0] as HTMLElement).style.marginLeft).toBe('12px');
    expect(rows[2].getAttribute('data-group-depth')).toBe('0');
  });

  it('collapses more than four conditions but keeps the pipeline visible', () => {
    render(<RuleConditionsCard data={parsed(6)} />);
    const toggle = screen.getByRole('button', { name: /Rule conditions/ });
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(within(toggle).getByText(/6 conditions/)).toBeTruthy();
    expect(screen.queryByText('f3')).toBeNull();
    expect(screen.getByText('Pipeline')).toBeTruthy();
    fireEvent.click(toggle);
    expect(screen.getByText('f3')).toBeTruthy();
  });

  it('renders from the page with the hook error', () => {
    m.predicates = { data: null, loading: false, error: { message: 'HTTP 500' } };
    renderDetail();
    expect(screen.getByText(/could not be loaded: HTTP 500/)).toBeTruthy();
  });
});

describe('timeline', () => {
  it('pluralizes the overflow with the entity noun', () => {
    const counts = new Map(Array.from({ length: 13 }, (_, i) => [`user${i}`, 13 - i] as [string, number]));
    const v = view([{ 'actor.user.name': 'user0', timestamp: '2026-12-05T20:00:00Z' }]);
    render(<EventTimelineDensity view={v} entityCounts={counts} noun="user" />);
    expect(screen.getByText('+ 3 more users')).toBeTruthy();
    expect(screen.getByText('Top users')).toBeTruthy();
  });

  it('says when no event carries a timestamp', () => {
    renderDetail({ view: view([{ 'actor.user.name': 'a' }, { 'actor.user.name': 'b' }]) });
    expect(screen.getByText('No event timestamps available for timeline')).toBeTruthy();
  });

  it('renders timeline and contributing event timestamps for OCSF numeric epoch-ms `time`', () => {
    const events = [
      { id: 'e1', 'actor.user.name': 'aperez', 'process.name': 'svchost.exe', time: 1796684982016 },
      { id: 'e2', 'actor.user.name': 'aperez', 'process.name': 'svchost.exe', time: 1796685042016 },
    ];
    renderDetail({
      view: {
        ...view(events),
        detectedAt: new Date('2026-12-07T23:11:06.000Z'),
        firstSeen: new Date(1796684982016),
        lastSeen: new Date(1796685042016),
      },
    });
    expect(screen.queryByText('No event timestamps available for timeline')).toBeNull();
    expect(screen.getByText('2026-12-07T23:09:42.016Z')).toBeTruthy();
    expect(screen.getByText('2026-12-07T23:10:42.016Z')).toBeTruthy();
  });
});
