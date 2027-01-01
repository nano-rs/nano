// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import type { Alert, DetectionRule } from '@/lib/api/types';

const mockState = vi.hoisted(() => ({
  alert: null as Alert | null,
  rule: null as DetectionRule | null,
  capabilities: {
    cases: true,
    continuousBaselines: true,
    hunts: true,
    risk: false,
    melod: false,
    notebooks: false,
  },
  permissions: new Set([
    'alerts:view',
    'alerts:acknowledge',
    'alerts:close',
    'alerts:assign',
    'cases:view',
    'cases:edit',
    'hunts:view',
    'prevalence:view',
  ]),
  refetchAlert: vi.fn(),
  toast: vi.fn(),
}));

const mockApi = vi.hoisted(() => ({
  acknowledgeAlert: vi.fn(),
  closeAlert: vi.fn(),
  assignAlert: vi.fn(),
  getCase: vi.fn(),
  listCases: vi.fn(),
  addAlertToCase: vi.fn(),
  hunts: {
    lead: vi.fn(),
  },
  baselines: {
    getEntityBaseline: vi.fn(),
    listEpisodes: vi.fn(),
  },
}));

vi.mock('@/lib/api', () => ({ api: mockApi }));
vi.mock('@/hooks/use-api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/hooks/use-api')>();
  return {
    ...actual,
    useAlert: () => ({
      data: mockState.alert,
      loading: false,
      error: null,
      refetch: mockState.refetchAlert,
    }),
    useDetection: () => ({
      data: mockState.rule,
      loading: false,
      error: null,
    }),
  };
});
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mockState.permissions.has(p),
    user: { id: 'user_1', name: 'Dan Lussier', email: 'dan@example.com' },
  }),
}));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: mockState.capabilities }),
  useCapabilitiesOptional: () => ({ capabilities: mockState.capabilities }),
}));
vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: mockState.toast }),
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/hooks/useRecentActivity', () => ({
  useRecordActivity: () => ({ recordView: vi.fn() }),
}));
vi.mock('@/hooks/useSchemaEntityMap', () => ({
  useSchemaEntityMap: () => ({ schema: 'ocsf', resolveEntityType: () => undefined }),
}));
vi.mock('@/hooks/useSchemaFieldMap', () => ({
  useIsOcsfOptional: () => true,
  useSchemaFieldMap: () => ({ profile: 'ocsf', ready: true }),
}));
vi.mock('@/hooks/use-alert-assignees', () => ({
  useAlertAssignees: () => ({
    users: [{ id: 'user_2', display_name: 'Maya Chen', username: 'mchen' }],
    loading: false,
    error: null,
    retry: vi.fn(),
  }),
}));
vi.mock('@/contexts/pivt-page', () => ({
  definePivtAction: (spec: unknown) => spec,
  usePivtPage: vi.fn(),
}));
vi.mock('@/enterprise/components/risk/RiskNotableBreakdown', () => ({
  RiskNotableBreakdown: () => null,
}));

import { AlertDetail } from './AlertDetail';

const SAMPLE_RULE: DetectionRule = {
  id: 'rule_iam_1',
  name: 'Manual Behavioral Cloud IAM Rule',
  query:
    'metadata.log_source="aws_cloudtrail" api.operation="secretsmanager:GetSecretValue"\n| stats dc(secret) as secrets by actor.user.name, src_endpoint.ip\n| where secrets > 2',
  severity: 'high', // Deliberately differs from alert.severity ('critical') to verify consistency!
  mode: 'alerting',
  mitre_tactics: ['Credential Access'],
  mitre_techniques: ['T1555'],
  tags: [],
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-20T00:00:00Z',
  match_count: 12,
};

function sampleAlert(overrides: Partial<Alert> = {}): Alert {
  return {
    id: 'alrt_secrets_1',
    rule_id: 'rule_iam_1',
    rule_name: 'Manual Behavioral Cloud IAM Rule',
    rule_query: SAMPLE_RULE.query,
    severity: 'critical',
    status: 'acknowledged',
    kind: 'detection',
    matched_event_count: 3,
    matched_events: [
      {
        headline: 'svc-deploy-ci read 3 production secrets',
        time: '2026-12-24T21:43:32.456Z',
        'actor.user.name': 'svc-deploy-ci',
        assumed_role: 'prod-deployer-role',
        'src_endpoint.ip': '10.42.18.104',
        'api.operation': 'secretsmanager:GetSecretValue',
        secrets: ['prod/db/replica', 'prod/stripe/webhook', 'prod/ci/signing-key'],
      },
    ],
    assigned_to: 'user_1',
    assignee_name: 'Dan Lussier',
    acknowledged_by: 'Dan Lussier',
    acknowledged_at: '2026-12-24T21:44:00Z',
    case_id: 'case_3_uuid',
    case_number: 3,
    source_types: ['aws_cloudtrail'],
    triage_verdict: 'likely_true_positive',
    triage_confidence: 0.92,
    created_at: '2026-12-24T21:43:32Z',
    ...overrides,
  };
}

function renderDetail(path = '/alerts/alrt_secrets_1') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/alerts/:id" element={<AlertDetail />} />
        <Route path="/alerts" element={<div data-testid="alerts-route" />} />
        <Route path="/cases/:id" element={<div data-testid="case-route" />} />
        <Route path="/hunts/leads/:id" element={<div data-testid="hunt-lead-route" />} />
        <Route path="/rules/:id/matches" element={<div data-testid="rule-matches-route" />} />
        <Route path="/search" element={<div data-testid="search-route" />} />
        <Route path="/baselines" element={<div data-testid="baselines-route" />} />
      </Routes>
    </MemoryRouter>,
  );
}

afterEach(cleanup);

beforeEach(() => {
  vi.clearAllMocks();
  mockState.alert = sampleAlert();
  mockState.rule = SAMPLE_RULE;
  mockState.capabilities = {
    cases: true,
    continuousBaselines: true,
    hunts: true,
    risk: false,
    melod: false,
    notebooks: false,
  };
  mockState.permissions = new Set([
    'alerts:view',
    'alerts:acknowledge',
    'alerts:close',
    'alerts:assign',
    'cases:view',
    'cases:edit',
    'hunts:view',
    'prevalence:view',
  ]);
  mockApi.baselines.getEntityBaseline.mockResolvedValue(null);
  mockApi.baselines.listEpisodes.mockResolvedValue({ items: [] });
  mockApi.listCases.mockResolvedValue({ cases: [] });
  mockApi.hunts.lead.mockResolvedValue(null);
});

describe('AlertDetail rework (NAN-6473)', () => {
  it('renders headline, inline copyable Alert ID, triage verdict/MITRE/sources, aligned facts & baseline, Why it fired, and Activity', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });

    renderDetail();

    expect(
      screen.getByRole('heading', { level: 1, name: 'svc-deploy-ci read 3 production secrets' }),
    ).toBeTruthy();

    // Consistent severity: shows alert.severity (Critical), never contradicts with rule.severity (High).
    expect(screen.getByTestId('alert-severity').textContent).toBe('Critical');
    expect(screen.queryByText('Detection context')).toBeNull();
    expect(screen.queryByText(/linked notebooks/i)).toBeNull();

    // Inline copyable Alert ID chip in meta row.
    const idChip = screen.getByTestId('alert-id-chip');
    expect(idChip.textContent).toContain('alrt_secrets_1');
    fireEvent.click(screen.getByTestId('copy-alert-id-inline'));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith('alrt_secrets_1');
    });

    // Triage verdict with confidence in header meta row + MITRE in tags strip (not duplicated in Facts).
    expect(screen.getByTestId('alert-triage-verdict').textContent).toContain(
      'Likely true positive (92%)',
    );
    const tagsRow = screen.getByTestId('alert-tags-row');
    expect(tagsRow.textContent).toContain('T1555');
    expect(tagsRow.textContent).toContain('Credential Access');
    expect(tagsRow.textContent).not.toContain('aws_cloudtrail');

    // Primary button links to Open CASE-3 when linked to a case.
    const caseBtn = screen.getByTestId('open-linked-case');
    expect(caseBtn.textContent).toBe('Open CASE-3');
    expect(caseBtn.getAttribute('href')).toBe('/cases/case_3_uuid');

    // Facts grid shows extracted high-signal OCSF facts + Source (without duplicating MITRE/triage badges).
    const factsGrid = screen.getByTestId('alert-facts-grid');
    expect(factsGrid.textContent).toContain('svc-deploy-ci');
    expect(factsGrid.textContent).toContain('prod-deployer-role');
    expect(factsGrid.textContent).toContain('10.42.18.104');
    expect(factsGrid.textContent).toContain('secretsmanager:GetSecretValue');
    expect(factsGrid.textContent).toContain('aws_cloudtrail');
    expect(factsGrid.textContent).not.toContain('Triage verdict');
    expect(factsGrid.textContent).not.toContain('T1555');

    // Fact value copy button works directly.
    fireEvent.click(within(factsGrid).getByRole('button', { name: 'Copy From' }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith('10.42.18.104');
    });

    // Calm neutral aligned baseline slot with View baseline link.
    await waitFor(() => {
      const slot = screen.getByTestId('alert-baseline-slot');
      expect(slot.className).toContain('items-baseline');
      expect(slot.textContent).toContain("None yet for this entity, so we can't say if it's unusual.");
      expect(slot.textContent).toContain('View baseline');
      expect(slot.innerHTML).not.toContain('text-warning');
      expect(slot.innerHTML).not.toContain('text-destructive');
    });

    // Why it fired links to /rules/:ruleId/matches and renders copyable line-numbered logic.
    const whySection = screen.getByTestId('alert-why-it-fired');
    const ruleLink = whySection.querySelector('a');
    expect(ruleLink?.getAttribute('href')).toBe('/rules/rule_iam_1/matches');
    expect(whySection.textContent).toContain('secretsmanager:GetSecretValue');
    fireEvent.click(screen.getByTestId('copy-rule-query'));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(SAMPLE_RULE.query);
    });

    // Activity lists chronological lifecycle events.
    const activity = screen.getByTestId('alert-activity');
    expect(activity.textContent).toContain('Alert raised');
    expect(activity.textContent).toContain('Added to CASE-3');
    expect(activity.textContent).toContain('Acknowledged by Dan Lussier');
  });

  it('renders hunt-finding title, Show full hunt escalation CTA, omits raw event UUID Id fact, and resolves baseline entity', async () => {
    mockState.rule = null;
    mockState.alert = sampleAlert({
      id: 'alert_020ttt8rq98ebrra45m3qfj85d',
      kind: 'hunt_finding',
      source_id: 'lead_01k9h4x8abc123',
      rule_id: undefined,
      rule_name: undefined,
      rule_query: undefined,
      severity: 'high',
      status: 'new',
      assigned_to: undefined,
      assignee_name: undefined,
      acknowledged_at: undefined,
      acknowledged_by: undefined,
      triage_verdict: undefined,
      triage_confidence: undefined,
      case_id: 'case_1_uuid',
      case_number: 1,
      source_types: ['mizan2_windows'],
      matched_event_count: 3,
      matched_events: [
        {
          id: '01a2cb4c-82f8-8bba-8003-b45962f77f81',
          message: '10.10.1.20',
          source_type: 'mizan2_windows',
          timestamp: '2026-12-31T08:51:58.840Z',
          _hunt_event_ref: { idx: 0 },
        },
        {
          id: '01a2cb4c-5fbe-83ef-8008-5d0717475638',
          message: 'w3wp.exe -> "powershell.exe" -NonInteractive -ExecutionPolicy Bypass',
          source_type: 'mizan2_windows',
          timestamp: '2026-12-31T08:51:49.822Z',
        },
      ],
    });
    mockApi.hunts.lead.mockResolvedValue({
      lead: {
        id: 'lead_01k9h4x8abc123',
        hunt_title: 'IIS Webshell PowerShell Lateral Movement',
        entity_value: '10.10.1.20',
        entity_type: 'ip',
        mitre_technique: 'T1059.001',
      },
      evidence: [],
    });

    renderDetail('/alerts/alert_020ttt8rq98ebrra45m3qfj85d');

    // Enriched hunt headline replaces generic "Detection alert".
    await waitFor(() => {
      expect(
        screen.getByRole('heading', {
          level: 1,
          name: 'IIS Webshell PowerShell Lateral Movement (10.10.1.20)',
        }),
      ).toBeTruthy();
    });
    expect(screen.getByTestId('alert-source-badge').textContent).toBe('Hunt finding');

    // Prominent "Show full hunt escalation" CTA alongside "Open CASE-1".
    const huntCta = screen.getByTestId('show-hunt-escalation');
    expect(huntCta.textContent).toContain('Show full hunt escalation');
    expect(huntCta.getAttribute('href')).toBe('/hunts/leads/lead_01k9h4x8abc123');
    expect(screen.getByTestId('open-linked-case').textContent).toBe('Open CASE-1');

    // Raw event UUID "Id" is NEVER shown in Facts; real Source & Entity facts appear; MITRE lives in tags row.
    const factsGrid = screen.getByTestId('alert-facts-grid');
    expect(factsGrid.textContent).not.toContain('01a2cb4c-82f8-8bba-8003-b45962f77f81');
    expect(factsGrid.textContent).toContain('mizan2_windows');
    expect(factsGrid.textContent).toContain('10.10.1.20');
    expect(screen.getByTestId('alert-tags-row').textContent).toContain('T1059.001');

    // Origin copy button copies the hunt title (Finding ID copies lead_* separately).
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    fireEvent.click(within(factsGrid).getByRole('button', { name: 'Copy Origin' }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith('IIS Webshell PowerShell Lateral Movement');
    });

    // Baseline lookup ran for the hunt finding entity (10.10.1.20).
    await waitFor(() => {
      expect(mockApi.baselines.getEntityBaseline).toHaveBeenCalledWith(
        '10.10.1.20',
        6,
        expect.any(AbortSignal),
      );
    });
  });

  it('brackets IPv6+port targets and emits exact schema-aware Search pivots for IPv6, URLs with query strings, and hunt entity types', async () => {
    mockState.rule = null;
    mockState.alert = sampleAlert({
      kind: 'hunt_finding',
      source_id: 'lead_01ipv6url',
      rule_id: undefined,
      rule_name: undefined,
      rule_query: undefined,
      matched_events: [
        {
          'dst_endpoint.ip': '2001:db8::1',
          'dst_endpoint.port': 443,
          'http_request.url.url_string': 'https://evil.example/c2?id=42&a=b',
          source_type: 'proxy',
        },
      ],
    });
    mockApi.hunts.lead.mockResolvedValue({
      lead: {
        id: 'lead_01ipv6url',
        hunt_title: 'Suspicious C2 Beacon',
        entity_value: 'alice@corp.example',
        entity_type: 'email',
      },
      evidence: [],
    });

    renderDetail('/alerts/alrt_secrets_1');

    const factsGrid = screen.getByTestId('alert-facts-grid');
    expect(factsGrid.textContent).toContain('[2001:db8::1]:443');

    const readSearchQ = (href: string | null) =>
      new URLSearchParams((href ?? '').split('#')[1] ?? '').get('q') ?? '';

    const targetPivot = within(factsGrid).getByRole('link', { name: 'Search Target in logs' });
    const targetQ = readSearchQ(targetPivot.getAttribute('href'));
    expect(targetQ).toContain('2001:db8::1');
    expect(targetQ).not.toContain('[2001:db8::1]:443');

    // URL containing `?` must use exact IN (...) filter so `?` is never treated as a wildcard.
    const urlPivot = within(factsGrid).getByRole('link', { name: 'Search URL in logs' });
    const urlQ = readSearchQ(urlPivot.getAttribute('href'));
    expect(urlQ).toContain('IN ("https://evil.example/c2?id=42&a=b")');

    // Hunt entity_type='email' gets a schema-aware email/user Search pivot.
    await waitFor(() => {
      const entityPivot = within(factsGrid).getByRole('link', { name: 'Search Entity in logs' });
      const entityQ = readSearchQ(entityPivot.getAttribute('href'));
      expect(entityQ).toContain('email.from="alice@corp.example"');
    });

    // Hunt entity_type='hash' and http_request.url.hostname emit exact hash & domain pivots.
    cleanup();
    mockState.alert = sampleAlert({
      kind: 'hunt_finding',
      source_id: 'lead_01hash',
      rule_id: undefined,
      rule_name: undefined,
      rule_query: undefined,
      matched_events: [
        {
          'http_request.url.hostname': 'c2.evil.example',
          source_type: 'proxy',
        },
      ],
    });
    mockApi.hunts.lead.mockResolvedValue({
      lead: {
        id: 'lead_01hash',
        hunt_title: 'Malicious Binary Hash',
        entity_value: 'e3b0c44298fc1c149afbf4c8996fb924',
        entity_type: 'file_hash',
      },
      evidence: [],
    });

    renderDetail('/alerts/alrt_secrets_1');

    const hashFactsGrid = screen.getByTestId('alert-facts-grid');
    const domainPivot = within(hashFactsGrid).getByRole('link', { name: 'Search Domain in logs' });
    const domainQ = readSearchQ(domainPivot.getAttribute('href'));
    expect(domainQ).toContain('http_request.url.hostname="c2.evil.example"');
    expect(domainQ).not.toContain('url_string');

    await waitFor(() => {
      const hashPivot = within(hashFactsGrid).getByRole('link', { name: 'Search Entity in logs' });
      const hashQ = readSearchQ(hashPivot.getAttribute('href'));
      expect(hashQ).toContain('file.hashes.value="e3b0c44298fc1c149afbf4c8996fb924"');
      expect(hashQ).toContain('process.file.hashes.value="e3b0c44298fc1c149afbf4c8996fb924"');
    });
  });

  it('hides hunt escalation link in open-core, without hunts:view, or for unsafe source_id', () => {
    mockState.rule = null;
    mockState.alert = sampleAlert({
      kind: 'hunt_finding',
      source_id: 'lead_../evil',
      rule_id: undefined,
      rule_name: undefined,
      matched_events: [{ message: '10.10.1.20', source_type: 'mizan2_windows' }],
    });
    renderDetail();
    expect(screen.queryByTestId('show-hunt-escalation')).toBeNull();
    expect(mockApi.hunts.lead).not.toHaveBeenCalled();

    cleanup();
    mockState.alert = sampleAlert({
      kind: 'hunt_finding',
      source_id: 'lead_01valid',
      rule_id: undefined,
      rule_name: undefined,
      matched_events: [{ message: '10.10.1.20', source_type: 'mizan2_windows' }],
    });
    mockState.capabilities.hunts = false;
    renderDetail();
    expect(screen.queryByTestId('show-hunt-escalation')).toBeNull();
    expect(mockApi.hunts.lead).not.toHaveBeenCalled();
  });

  it('renders scrollable events table with inline field inspection and on-demand Raw JSON', () => {
    renderDetail();

    expect(screen.getByTestId('alert-events-summary').textContent).toBe(
      '3 matched, 1 kept as a sample',
    );
    expect(screen.getByTestId('alert-events-table')).toBeTruthy();

    const eventToggle = screen.getByRole('button', { name: 'Inspect event 1' });
    expect(eventToggle.getAttribute('aria-expanded')).toBe('false');
    expect(screen.queryByTestId('alert-event-expanded')).toBeNull();

    // Expand sample event row.
    fireEvent.click(eventToggle);
    expect(eventToggle.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByTestId('alert-event-expanded').textContent).toContain('10.42.18.104');
    expect(screen.queryByTestId('alert-event-raw-json')).toBeNull();

    // Toggle Raw JSON.
    fireEvent.click(screen.getByRole('button', { name: 'Raw JSON' }));
    expect(screen.getByTestId('alert-event-raw-json').textContent).toContain(
      '"assumed_role": "prod-deployer-role"',
    );
  });

  it('shows Add to case when unlinked in enterprise, and hides case & baseline links in open-core', async () => {
    mockState.alert = sampleAlert({ case_id: undefined, case_number: undefined });
    renderDetail();

    expect(screen.queryByTestId('open-linked-case')).toBeNull();
    expect(screen.getByTestId('add-to-case').textContent).toBe('Add to case');

    cleanup();
    mockState.capabilities.cases = false;
    mockState.capabilities.continuousBaselines = false;
    mockState.capabilities.hunts = false;
    renderDetail();

    expect(screen.queryByTestId('open-linked-case')).toBeNull();
    expect(screen.queryByTestId('add-to-case')).toBeNull();
    expect(screen.getByTestId('alert-baseline-slot').textContent).not.toContain('View baseline');
  });

  it('copies alert ID via overflow menu and supports Acknowledge when status is new', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    mockState.alert = sampleAlert({ status: 'new', acknowledged_at: undefined, acknowledged_by: undefined });
    mockApi.acknowledgeAlert.mockResolvedValue(sampleAlert({ status: 'acknowledged' }));

    renderDetail();

    fireEvent.click(screen.getByRole('button', { name: 'Acknowledge' }));
    await waitFor(() => {
      expect(mockApi.acknowledgeAlert).toHaveBeenCalledWith('alrt_secrets_1');
    });

    // Open overflow menu and click Copy alert ID.
    const moreBtn = screen.getByRole('button', { name: 'More actions' });
    fireEvent.pointerDown(moreBtn);
    fireEvent.click(moreBtn);
    await waitFor(() => {
      expect(screen.getByRole('menuitem', { name: 'Copy alert ID' })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole('menuitem', { name: 'Copy alert ID' }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith('alrt_secrets_1');
    });
  });

  it('summarizes baseline context and active episodes cleanly when baseline data exists', async () => {
    mockApi.baselines.getEntityBaseline.mockResolvedValue({
      subject: 'svc-deploy-ci',
      active_days: 14,
      total_events: 420,
      novelty_rate_28d: 0.04,
      coverage: 'established',
    });
    mockApi.baselines.listEpisodes.mockResolvedValue({
      items: [{ id: 'ep_1', status: 'open', title: 'Unusual secret reads', deviationCount: 3, maxSurpriseBits: 9.2 }],
    });

    renderDetail();

    await waitFor(() => {
      const slot = screen.getByTestId('alert-baseline-slot');
      expect(slot.textContent).toContain('1 active deviation episode across 14d of activity.');
      expect(slot.textContent).toContain('View baseline');
      expect(slot.textContent).toContain('Search deviations');
      expect(screen.getByTestId('alert-baseline-episodes').textContent).toContain(
        'Unusual secret reads',
      );
    });
  });

  it('preserves MonitorAlertHero for observability monitor alerts', () => {
    mockState.alert = sampleAlert({
      kind: 'metric_monitor',
      rule_id: undefined,
      rule_name: undefined,
      matched_events: [
        {
          monitor_id: 'mon_1',
          monitor_name: 'API p99 latency',
          metric_name: 'http.server.duration',
          comparator: 'gt',
          value: 850,
          threshold: 500,
          window_secs: 300,
        },
      ],
    });
    mockState.rule = null;

    renderDetail();

    expect(screen.getByRole('heading', { level: 1, name: 'API p99 latency' })).toBeTruthy();
    expect(screen.getByText('Breach payload')).toBeTruthy();
  });

  it('opens Close alert dialog with Disposition and inline owner assign picker', async () => {
    mockApi.closeAlert.mockResolvedValue(sampleAlert({ status: 'closed', disposition: 'true_positive' }));
    renderDetail();

    fireEvent.click(screen.getByRole('button', { name: 'Close alert' }));
    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeTruthy();
    });
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).toContain('Disposition');

    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

    // Clicking owner in meta row opens the inline Assign owner dialog.
    fireEvent.click(screen.getByTestId('alert-owner-trigger'));
    await waitFor(() => {
      expect(screen.getByText('Assign owner')).toBeTruthy();
    });
  });
});
