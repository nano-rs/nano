// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type {
  DailyStat,
  DetectionMatchesResponse,
  DetectionRule,
  ScheduleLagSummary,
} from '@/lib/api/types';
import { RulesOverview } from '@/components/rules/RulesOverview';

const mocks = vi.hoisted(() => ({
  rules: [] as DetectionRule[],
  rulesLoading: false,
  rulesError: null as { message: string } | null,
  stats: {} as Record<string, DailyStat[]>,
  todayCounts: {} as Record<string, number>,
  schedulingLag: undefined as ScheduleLagSummary | undefined,
  alertsTotal: 0,
  matchesByRule: {} as Record<string, DetectionMatchesResponse | null>,
  matchesLoading: false,
  perms: new Set<string>([
    'detections:view',
    'detections:create',
    'detections:edit',
    'detections:promote',
    'detections:delete',
    'rule_repositories:view',
    'search:execute',
    'melod:chat',
    'melod:detection',
  ]),
  melod: true,
  refetch: vi.fn(),
  refetchTodayCounts: vi.fn(),
  bulkUpdateRules: vi.fn(),
  deleteDetection: vi.fn(),
  openPivtPanel: vi.fn(),
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  return {
    ...actual,
    api: {
      ...(actual.api as Record<string, unknown>),
      bulkUpdateRules: (...args: unknown[]) => mocks.bulkUpdateRules(...args),
      deleteDetection: (...args: unknown[]) => mocks.deleteDetection(...args),
    },
  };
});

vi.mock('@/hooks/use-api', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  const idle = () => ({ data: undefined, loading: false, error: null, refetch: vi.fn(), mutate: vi.fn() });
  const stubs: Record<string, unknown> = {};
  for (const key of Object.keys(actual)) {
    stubs[key] = typeof actual[key] === 'function' && key.startsWith('use') ? idle : actual[key];
  }
  return {
    ...stubs,
    useDetections: () => ({
      data: mocks.rulesLoading || mocks.rulesError ? null : mocks.rules,
      loading: mocks.rulesLoading,
      error: mocks.rulesError,
      refetch: mocks.refetch,
    }),
    useDetectionStats: () => ({ data: mocks.stats, loading: false }),
    useTodayCounts: () => ({ data: mocks.todayCounts, refetch: mocks.refetchTodayCounts }),
    useAlertCounts: () => ({ data: { total: mocks.alertsTotal } }),
    useSchedulingLag: () => ({ data: mocks.schedulingLag }),
    useDetectionMatches: (id?: string) => ({
      data: id ? (mocks.matchesByRule[id] ?? null) : null,
      loading: mocks.matchesLoading,
      error: null,
      refetch: vi.fn(),
    }),
  };
});

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mocks.perms.has(p),
    user: { id: 'u1', name: 'Analyst' },
  }),
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: { melod: mocks.melod } }),
}));

vi.mock('@/enterprise/components/pivt/commands/router', () => ({
  openPivtPanel: (...args: unknown[]) => mocks.openPivtPanel(...args),
}));

vi.mock('@/contexts/pivt-page', () => ({
  definePivtAction: (x: unknown) => x,
  usePivtPage: () => {},
}));

vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));

import { Rules } from './Rules';

function makeRule(over: Partial<DetectionRule> & { id: string; name: string }): DetectionRule {
  return {
    query: 'class_uid=3002 status_id=2\n| stats count() as fails by user.name\n| where fails > 10',
    severity: 'high',
    mode: 'alerting',
    detection_mode: 'scheduled',
    mitre_tactics: ['Credential Access'],
    mitre_techniques: ['T1110'],
    author: 'dlussier',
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

function selectOption(triggerLabel: string, optionText: string) {
  const trigger = screen.getByRole('combobox', { name: triggerLabel });
  fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false });
  fireEvent.click(trigger);
  fireEvent.click(screen.getByRole('option', { name: optionText }));
}

beforeEach(() => {
  currentUrl = '';
  mocks.rulesLoading = false;
  mocks.rulesError = null;
  mocks.matchesLoading = false;
  mocks.melod = true;
  mocks.perms = new Set([
    'detections:view',
    'detections:create',
    'detections:edit',
    'detections:promote',
    'detections:delete',
    'rule_repositories:view',
    'search:execute',
    'melod:chat',
    'melod:detection',
  ]);
  mocks.refetch.mockReset();
  mocks.refetchTodayCounts.mockReset();
  mocks.openPivtPanel.mockReset();
  mocks.bulkUpdateRules.mockReset().mockResolvedValue({ updated: 1, skipped: 0, failed: [] });
  mocks.deleteDetection.mockReset().mockResolvedValue(undefined);

  // Polyfill pointer capture / scrollIntoView for Radix Select in jsdom.
  if (!Element.prototype.hasPointerCapture) {
    Element.prototype.hasPointerCapture = () => false;
  }
  if (!Element.prototype.setPointerCapture) {
    Element.prototype.setPointerCapture = () => {};
  }
  if (!Element.prototype.releasePointerCapture) {
    Element.prototype.releasePointerCapture = () => {};
  }
  Element.prototype.scrollIntoView = () => {};
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );

  const now = Date.now();
  mocks.rules = [
    makeRule({
      id: 'r-firing',
      name: 'cloudtrail_access_denied_burst',
      severity: 'medium',
      mode: 'alerting',
      detection_mode: 'scheduled',
      mitre_tactics: ['Discovery'],
      author: 'dlussier',
      query: 'metadata.log_source="aws_cloudtrail" status_id=2\n| stats count() as denied_count by actor.user.name',
      last_match_at: new Date(now - 5 * 60_000).toISOString(),
    }),
    makeRule({
      id: 'r-month',
      name: 's3_bucket_public_read_enabled',
      severity: 'critical',
      mode: 'live',
      detection_mode: 'real-time',
      mitre_tactics: ['Exfiltration'],
      author: 'mchen',
      query: 'metadata.log_source="aws_cloudtrail" api.operation="PutBucketAcl"',
      // 14 days ago: verifies 8-30d live rules land in "This month" (never orphaned).
      last_match_at: new Date(now - 14 * 86_400_000).toISOString(),
    }),
    makeRule({
      id: 'r-silent',
      name: 'rundll32_javascript_c2_beacon',
      severity: 'high',
      mode: 'live',
      detection_mode: 'scheduled',
      mitre_tactics: ['Command and Control'],
      author: '',
      query: 'process.name="rundll32.exe" process.cmd_line="*javascript:*"',
      last_match_at: undefined,
    }),
    makeRule({
      id: 'r-staging',
      name: 'kerberoasting_tgs_request_rc4_encryption',
      severity: 'high',
      mode: 'staging',
      detection_mode: 'scheduled',
      mitre_tactics: ['Credential Access'],
      author: 'skumar',
      query: 'class_uid=3002 ticket_encryption="0x17"',
      last_match_at: undefined,
    }),
    makeRule({
      id: 'r-paused',
      name: 'legacy_smb_lateral_check',
      severity: 'low',
      mode: 'paused',
      detection_mode: 'scheduled',
      mitre_tactics: ['Lateral Movement'],
      author: 'skumar',
      query: 'dst_endpoint.port=445',
      last_match_at: undefined,
    }),
  ];
  mocks.stats = {
    'r-firing': [{ date: new Date(now).toISOString().slice(0, 10), match_count: 14, alert_count: 3 }],
    'r-month': [{ date: new Date(now - 14 * 86_400_000).toISOString().slice(0, 10), match_count: 5, alert_count: 0 }],
  };
  mocks.todayCounts = { 'r-firing': 14 };
  mocks.matchesByRule = {
    'r-firing': {
      total: 14,
      matches: [
        {
          id: 'm1',
          detected_at: '2026-12-24T17:05:00Z',
          severity: 'medium',
          status: 'open',
          event_count: 14,
          events: [{ _match_entity: 'ec2-prod-web-04', _match_event_label: 'AccessDenied burst' }],
        },
        {
          id: 'm2',
          detected_at: '2026-12-24T17:00:00Z',
          severity: 'medium',
          status: 'open',
          event_count: 1,
          events: [{ _match_entity: 'srv-auth-03' }],
        },
      ],
    },
    'r-silent': { total: 0, matches: [] },
    'r-staging': { total: 0, matches: [] },
    'r-paused': { total: 0, matches: [] },
  };
  mocks.schedulingLag = {
    total: 3,
    behind_schedule: 1,
    max_lag_secs: 360,
    p95_lag_secs: 60,
    over_2x_interval: 0,
    behind_grace_secs: 30,
    degraded: false,
    worst: [
      {
        rule_id: 'r-firing',
        rule_name: 'windows_failed_login_threshold',
        lag_secs: 360,
        interval_secs: 60,
        over_2x_interval: false,
      },
    ],
    measured_at: '2026-12-24T17:05:00Z',
  };
  mocks.alertsTotal = 26;
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('NAN-6163 / NAN-6364 Detection rules landing page & 4-card overview', () => {
  it('renders header actions, 4 overview cards (fleet, firing, review, health), and removes legacy chrome', () => {
    const { container } = renderRules('/rules');

    // Header title + actions
    expect(screen.getByRole('heading', { level: 1, name: 'Detection rules' })).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Repositories' }).getAttribute('href')).toBe('/rules/repositories');
    expect(screen.getByRole('link', { name: 'Retro-hunt' }).getAttribute('href')).toBe('/rules/retro-hunt/new');
    expect(screen.getByRole('button', { name: 'Draft with pivt' })).toBeTruthy();
    expect(screen.getByRole('link', { name: 'New rule' }).getAttribute('href')).toBe('/rules/editor/new');

    // Draft with pivt opens pivt
    fireEvent.click(screen.getByRole('button', { name: 'Draft with pivt' }));
    expect(mocks.openPivtPanel).toHaveBeenCalledWith('@detection ');

    // 4-card overview: Detection fleet, Firing now, Needs review, Fleet health
    const overview = screen.getByTestId('rules-overview');
    expect(within(overview).getAllByRole('article')).toHaveLength(4);
    expect(within(overview).getByText('Detection fleet')).toBeTruthy();
    expect(within(overview).getByText('live rules')).toBeTruthy();
    expect(within(overview).getByText('5 total')).toBeTruthy();
    expect(within(overview).getByText('Firing now')).toBeTruthy();
    expect(within(overview).getByText('26')).toBeTruthy();
    expect(within(overview).getByText('Needs review')).toBeTruthy();
    expect(within(overview).getByText('silent rule')).toBeTruthy();
    expect(within(overview).getByText('running late')).toBeTruthy();
    expect(within(overview).getByTestId('schedule-lag')).toBeTruthy();
    expect(overview.textContent).toContain('windows_failed_login_threshold, 6m behind');

    // Clicking severity in Detection fleet filters the rule list
    fireEvent.click(within(overview).getByRole('button', { name: /Crit/ }));
    expect(currentUrl).toBe('/rules?severity=critical');
    fireEvent.click(within(overview).getByRole('button', { name: /Crit/ }));
    expect(currentUrl).toBe('/rules');

    // Legacy chrome stays removed: no refresh button, no keyboard hint badges, no tactic chip strip, no em-dashes
    expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
    expect(screen.queryByRole('group', { name: 'Filter by tactic' })).toBeNull();
    expect(container.querySelector('kbd')).toBeNull();
    expect(container.querySelector('.animate-pulse, .animate-ping')).toBeNull();
    expect(container.textContent).not.toContain('—');
  });

  it('shows All on time when scheduling lag is zero and navigates to silent tuning from Needs review', () => {
    mocks.schedulingLag = {
      total: 2,
      behind_schedule: 0,
      max_lag_secs: 4,
      p95_lag_secs: 2,
      over_2x_interval: 0,
      behind_grace_secs: 30,
      degraded: false,
      worst: [],
      measured_at: '2026-12-24T17:05:00Z',
    };
    mocks.rules = mocks.rules.filter((r) => r.mode !== 'paused');
    renderRules('/rules');

    const overview = screen.getByTestId('rules-overview');
    expect(within(overview).getByText('All on time')).toBeTruthy();
    fireEvent.click(within(overview).getByRole('button', { name: /Review silent rules/ }));
    expect(currentUrl).toBe('/rules/tuning?tab=silent');
  });

  it('groups rules in exact order (Firing now, This month, Silent, Staging, Paused), omits empty groups, and renders column headers once', () => {
    renderRules('/rules');

    const groupHeadings = screen.getAllByRole('heading', { level: 2 });
    expect(groupHeadings.map((h) => h.textContent)).toEqual([
      'Firing now1Matched in the last hour',
      'This month1Matched in the last 30 days',
      'Silent1No matches in 30 days',
      'Staging1Not running yet',
      'Paused1Disabled',
    ]);

    // Column headings appear ONCE across the entire page (on the first group).
    expect(screen.getAllByText('Last 28 days')).toHaveLength(1);
    expect(screen.getAllByText('Last match')).toHaveLength(1);
    expect(screen.getAllByText('Severity')).toHaveLength(1);

    // Omitting Firing now moves column headers onto This month (the first non-empty group).
    cleanup();
    mocks.rules = mocks.rules.filter((r) => r.id !== 'r-firing');
    renderRules('/rules');
    expect(screen.queryByTestId('rule-group-firing')).toBeNull();
    const monthGroup = screen.getByTestId('rule-group-active');
    expect(within(monthGroup).getByText('Last 28 days')).toBeTruthy();
    expect(screen.getAllByText('Last 28 days')).toHaveLength(1);
  });

  it('reconciles todayCount so a live rule that matched today never shows Never or lands in Silent', () => {
    mocks.rules = [
      makeRule({
        id: 'r-reconciled',
        name: 'today_matched_without_timestamp',
        mode: 'live',
        last_match_at: undefined,
      }),
    ];
    mocks.todayCounts = { 'r-reconciled': 4 };
    mocks.stats = {};

    renderRules('/rules');
    expect(screen.queryByTestId('rule-group-silent')).toBeNull();
    const monthGroup = screen.getByTestId('rule-group-active');
    expect(within(monthGroup).getByText('today_matched_without_timestamp')).toBeTruthy();
    expect(within(monthGroup).getByText('Today')).toBeTruthy();
    expect(within(monthGroup).queryByText('Never')).toBeNull();
  });

  it('filters by search (name, logic, tactic, owner), severity, tactic, and mode with URL sync and Clear button', () => {
    renderRules('/rules');
    const search = screen.getByLabelText('Search rules') as HTMLInputElement;

    // Clear link is hidden when no filters are active.
    expect(screen.queryByRole('button', { name: 'Clear' })).toBeNull();

    // Search matches logic
    fireEvent.change(search, { target: { value: 'PutBucketAcl' } });
    expect(screen.getByText('s3_bucket_public_read_enabled')).toBeTruthy();
    expect(screen.queryByText('cloudtrail_access_denied_burst')).toBeNull();
    expect(currentUrl).toBe('/rules?q=PutBucketAcl');

    // Search matches owner
    fireEvent.change(search, { target: { value: 'skumar' } });
    expect(screen.getByText('kerberoasting_tgs_request_rc4_encryption')).toBeTruthy();
    expect(screen.getByText('legacy_smb_lateral_check')).toBeTruthy();
    expect(screen.queryByText('s3_bucket_public_read_enabled')).toBeNull();

    // Clear resets search + URL
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
    expect(currentUrl).toBe('/rules');
    expect(search.value).toBe('');

    // Radix Select dropdowns sync to ?severity=, ?tactic=, ?mode=
    selectOption('Severity', 'Critical');
    expect(currentUrl).toBe('/rules?severity=critical');
    expect(screen.getByText('s3_bucket_public_read_enabled')).toBeTruthy();
    expect(screen.queryByText('cloudtrail_access_denied_burst')).toBeNull();

    selectOption('Mode', 'Real-time');
    expect(currentUrl).toBe('/rules?severity=critical&mode=real-time');
    expect(screen.getByText('s3_bucket_public_read_enabled')).toBeTruthy();

    selectOption('Tactic', 'Exfiltration');
    expect(currentUrl).toBe('/rules?severity=critical&mode=real-time&tactic=Exfiltration');

    fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
    expect(currentUrl).toBe('/rules');
  });

  it('reads ?severity= (and legacy ?sev=), ?tactic=, ?mode=, ?q=, and preserves ?ids= from pivt', () => {
    renderRules('/rules?ids=r-firing,r-month&sev=critical&q=s3');
    expect(screen.getByText('s3_bucket_public_read_enabled')).toBeTruthy();
    expect(screen.queryByText('cloudtrail_access_denied_burst')).toBeNull();
    expect(screen.getByText(/from pivt/)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Show all rules' }));
    expect(currentUrl).toBe('/rules?sev=critical&q=s3');
  });

  it('enforces single-open inline accordion with nPL logic, recent matches, silent prompt, and contextual mode action', async () => {
    renderRules('/rules');

    const firingRow = screen.getByTestId('rule-row-r-firing');
    const silentRow = screen.getByTestId('rule-row-r-silent');
    const stagingRow = screen.getByTestId('rule-row-r-staging');

    // Expand Firing rule
    fireEvent.click(within(firingRow).getByRole('button', { name: /cloudtrail_access_denied_burst/ }));
    expect(firingRow.getAttribute('data-expanded')).toBe('true');
    expect(within(firingRow).getByText('Recent matches')).toBeTruthy();
    expect(within(firingRow).getByText('17:05')).toBeTruthy();
    expect(within(firingRow).getByRole('link', { name: 'ec2-prod-web-04' }).getAttribute('href')).toBe(
      '/rules/r-firing/matches?match=m1',
    );
    expect(within(firingRow).getByText('14 events')).toBeTruthy();
    expect(within(firingRow).getByText('1 event')).toBeTruthy();
    expect(within(firingRow).getByRole('link', { name: 'Edit' }).getAttribute('href')).toBe('/rules/editor/r-firing');
    expect(within(firingRow).getByRole('link', { name: 'Test on past data' }).getAttribute('href')).toBe(
      '/rules/editor/r-firing?test=1',
    );
    expect(within(firingRow).getByText('Owned by dlussier')).toBeTruthy();
    expect(within(firingRow).getByRole('button', { name: 'Pause' })).toBeTruthy();
    expect(within(firingRow).queryByText(/Either the threat/)).toBeNull();

    // Expanding Silent rule closes Firing rule (single-open accordion)
    fireEvent.click(within(silentRow).getByRole('button', { name: /rundll32_javascript_c2_beacon/ }));
    expect(firingRow.getAttribute('data-expanded')).toBe('false');
    expect(silentRow.getAttribute('data-expanded')).toBe('true');
    expect(
      within(silentRow).getByText(
        "Either the threat isn't there, or the rule or its data is broken. Test it on past data to find out.",
      ),
    ).toBeTruthy();
    // Empty author does not render "Owned by"
    expect(within(silentRow).queryByText(/Owned by/)).toBeNull();
    // No recent matches column when matches are empty
    expect(within(silentRow).queryByText('Recent matches')).toBeNull();

    // Expanding Staging rule shows "Set live" instead of "Pause" and invokes bulkUpdateRules
    fireEvent.click(within(stagingRow).getByRole('button', { name: /kerberoasting_tgs_request_rc4_encryption/ }));
    expect(silentRow.getAttribute('data-expanded')).toBe('false');
    expect(stagingRow.getAttribute('data-expanded')).toBe('true');
    fireEvent.click(within(stagingRow).getByRole('button', { name: 'Set live' }));
    await waitFor(() =>
      expect(mocks.bulkUpdateRules).toHaveBeenCalledWith({
        rule_ids: ['r-staging'],
        mode: 'live',
      }),
    );
  });

  it('shows the inline bulk selection bar when rows are ticked and wires Set live, Pause, Delete (with confirm), and Clear selection', async () => {
    renderRules('/rules');

    expect(screen.queryByRole('toolbar', { name: 'Bulk rule actions' })).toBeNull();

    fireEvent.click(screen.getByRole('checkbox', { name: 'Select cloudtrail_access_denied_burst' }));
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select kerberoasting_tgs_request_rc4_encryption' }));

    const bar = screen.getByRole('toolbar', { name: 'Bulk rule actions' });
    expect(within(bar).getByText('2 selected')).toBeTruthy();

    fireEvent.click(within(bar).getByRole('button', { name: 'Pause' }));
    await waitFor(() =>
      expect(mocks.bulkUpdateRules).toHaveBeenCalledWith({
        rule_ids: ['r-firing', 'r-staging'],
        mode: 'paused',
      }),
    );

    // Re-select and test Delete with ConfirmDialog
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select legacy_smb_lateral_check' }));
    const barAfter = screen.getByRole('toolbar', { name: 'Bulk rule actions' });
    fireEvent.click(within(barAfter).getByRole('button', { name: 'Delete' }));
    expect(screen.getByText('Delete 1 rule?')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Delete 1 rule' }));
    await waitFor(() => expect(mocks.deleteDetection).toHaveBeenCalledWith('r-paused'));

    // Clear selection hides the bar
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select cloudtrail_access_denied_burst' }));
    fireEvent.click(screen.getByRole('button', { name: 'Clear selection' }));
    expect(screen.queryByRole('toolbar', { name: 'Bulk rule actions' })).toBeNull();
  });

  it('enforces RBAC gates for read-only, promote-only, and delete-only users', () => {
    // 1. Read-only (detections:view + search:execute only)
    mocks.perms = new Set(['detections:view', 'search:execute']);
    renderRules('/rules');
    expect(screen.queryByRole('link', { name: 'Repositories' })).toBeNull();
    expect(screen.queryByRole('link', { name: 'Retro-hunt' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Draft with pivt' })).toBeNull();
    expect(screen.queryByRole('link', { name: 'New rule' })).toBeNull();
    expect(screen.queryByRole('checkbox')).toBeNull();

    // Expanding a row shows Search-based Test on past data, no Edit, no Pause
    const firingRow = screen.getByTestId('rule-row-r-firing');
    fireEvent.click(within(firingRow).getByRole('button', { name: /cloudtrail_access_denied_burst/ }));
    expect(within(firingRow).queryByRole('link', { name: 'Edit' })).toBeNull();
    expect(within(firingRow).queryByRole('button', { name: 'Pause' })).toBeNull();
    expect(within(firingRow).getByRole('link', { name: 'Test on past data' }).getAttribute('href')).toMatch(
      /^\/search\?q=/,
    );

    // 2. Promote without delete: checkboxes + Set live / Pause, no Delete
    cleanup();
    mocks.perms = new Set(['detections:view', 'detections:promote']);
    renderRules('/rules');
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select cloudtrail_access_denied_burst' }));
    const promoteBar = screen.getByRole('toolbar', { name: 'Bulk rule actions' });
    expect(within(promoteBar).getByRole('button', { name: 'Set live' })).toBeTruthy();
    expect(within(promoteBar).getByRole('button', { name: 'Pause' })).toBeTruthy();
    expect(within(promoteBar).queryByRole('button', { name: 'Delete' })).toBeNull();

    // 3. Delete without promote: checkboxes + Delete, no Set live / Pause
    cleanup();
    mocks.perms = new Set(['detections:view', 'detections:delete']);
    renderRules('/rules');
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select cloudtrail_access_denied_burst' }));
    const deleteBar = screen.getByRole('toolbar', { name: 'Bulk rule actions' });
    expect(within(deleteBar).getByRole('button', { name: 'Delete' })).toBeTruthy();
    expect(within(deleteBar).queryByRole('button', { name: 'Set live' })).toBeNull();
    expect(within(deleteBar).queryByRole('button', { name: 'Pause' })).toBeNull();
  });

  it('keeps silent / and C keyboard shortcuts working and respects loading, error, and empty states', () => {
    renderRules('/rules');
    const search = screen.getByLabelText('Search rules');
    fireEvent.keyDown(window, { key: '/' });
    expect(document.activeElement).toBe(search);
    (document.activeElement as HTMLElement).blur();

    fireEvent.keyDown(window, { key: 'c' });
    expect(currentUrl).toBe('/rules/editor/new');

    // Error state with Retry
    cleanup();
    mocks.rulesError = { message: 'database unavailable' };
    renderRules('/rules');
    expect(screen.getByRole('alert')).toBeTruthy();
    expect(screen.getByText('Could not load rules')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(mocks.refetch).toHaveBeenCalledTimes(1);

    // Filtered empty state
    cleanup();
    mocks.rulesError = null;
    renderRules('/rules?q=nothing_matches_this_xyz');
    expect(screen.getByText(/No rules match\./)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(currentUrl).toBe('/rules');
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

  it('opens inline InspectorCard when a rule row is selected, steps with arrows, and routes to editor via Inspect full details (NAN-6151)', async () => {
    renderRules('/rules');

    expect(screen.queryByTestId('rule-inspector-card')).toBeNull();
    const firingRow = screen.getByTestId('rule-row-r-firing');
    fireEvent.click(within(firingRow).getByRole('button', { name: /cloudtrail_access_denied_burst/ }));

    const card = screen.getByTestId('rule-inspector-card');
    expect(card.textContent).toContain('cloudtrail_access_denied_burst');
    expect(card.textContent).toContain('T1110');
    expect(card.textContent).toContain('14');
    expect(card.textContent).not.toContain('—');

    // Quick Pause from inspector calls bulkUpdateRules.
    fireEvent.click(within(card).getByRole('button', { name: 'Pause' }));
    await waitFor(() =>
      expect(mocks.bulkUpdateRules).toHaveBeenCalledWith({
        rule_ids: ['r-firing'],
        mode: 'paused',
      }),
    );

    // ArrowDown steps to next rule, Escape dismisses inspector.
    fireEvent.keyDown(window, { key: 'ArrowDown' });
    expect(screen.getByTestId('rule-inspector-card').textContent).toContain('s3_bucket_public_read_enabled');
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByTestId('rule-inspector-card')).toBeNull();

    // Re-open and click Inspect full details to open the rule editor.
    fireEvent.click(within(firingRow).getByRole('button', { name: /cloudtrail_access_denied_burst/ }));
    fireEvent.click(screen.getByTestId('rule-inspect-full-btn'));
    expect(currentUrl).toBe('/rules/editor/r-firing');
  });
});
