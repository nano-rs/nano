// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import type { Alert as ApiAlert } from '@/lib/api/types';

const mockApi = vi.hoisted(() => ({
  listAlertsPage: vi.fn(),
  listCases: vi.fn(),
  acknowledgeAlert: vi.fn(),
  closeAlert: vi.fn(),
  assignAlert: vi.fn(),
  bulkAlerts: vi.fn(),
  addAlertToCase: vi.fn(),
}));

const mockState = vi.hoisted(() => ({
  capabilities: { cases: true, melod: false, notebooks: false, siemHealth: false },
  permissions: new Set([
    'alerts:view',
    'alerts:acknowledge',
    'alerts:close',
    'alerts:assign',
    'cases:view',
    'cases:edit',
  ]),
}));

vi.mock('@/lib/api', () => ({ api: mockApi }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mockState.permissions.has(p),
    user: { id: 'u1', name: 'Dan Lussier', email: 'dan@example.com' },
  }),
}));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: mockState.capabilities }),
}));
vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: vi.fn() }),
}));
vi.mock('@/hooks/use-alert-assignees', () => ({
  useAlertAssignees: () => ({
    users: [
      { id: 'u1', display_name: 'Dan Lussier', username: 'dlussier' },
      { id: 'u2', display_name: 'Maya Chen', username: 'mchen' },
    ],
    loading: false,
    error: null,
    retry: vi.fn(),
  }),
}));
vi.mock('@/hooks/useSchemaEntityMap', () => ({
  useSchemaEntityMap: () => ({ schema: 'ocsf', resolveEntityType: () => undefined }),
}));
vi.mock('@/contexts/pivt-page', () => ({
  definePivtAction: (spec: unknown) => spec,
  usePivtPage: vi.fn(),
}));

import { Alerts } from './Alerts';

afterEach(cleanup);

const now = Date.now();
const isoAgo = (minutes: number) => new Date(now - minutes * 60_000).toISOString();

const SAMPLE_ALERTS: ApiAlert[] = [
  {
    id: 'alrt_new_med_1',
    rule_id: 'rule_burst',
    rule_name: 'cloudtrail_access_denied_burst',
    severity: 'medium',
    status: 'new',
    kind: 'detection',
    matched_event_count: 47,
    matched_events: [
      {
        headline: 'bob.wilson was refused 47 times across 12 AWS actions',
        'actor.user.name': 'bob.wilson',
      },
    ],
    created_at: isoAgo(2),
  },
  {
    id: 'alrt_new_med_2',
    rule_id: 'rule_burst',
    rule_name: 'cloudtrail_access_denied_burst',
    severity: 'medium',
    status: 'new',
    kind: 'detection',
    matched_event_count: 33,
    matched_events: [
      {
        headline: 'bob.wilson was refused 33 times across 8 AWS actions',
        'actor.user.name': 'bob.wilson',
      },
    ],
    created_at: isoAgo(7),
  },
  {
    id: 'alrt_new_crit',
    rule_id: 'rule_s3',
    rule_name: 's3_bucket_public_read_enabled',
    severity: 'critical',
    status: 'new',
    kind: 'detection',
    matched_event_count: 1,
    matched_events: [{ headline: 'A storage bucket was opened to the public', bucket: 'corp-prod-logs' }],
    created_at: isoAgo(300),
  },
  {
    id: 'alrt_new_high',
    rule_id: 'rule_okta',
    rule_name: 'okta_impossible_travel',
    severity: 'high',
    status: 'new',
    kind: 'detection',
    matched_event_count: 2,
    matched_events: [{ headline: 'u.chen@acme signed in from two continents in 9 minutes', 'user.name': 'u.chen@acme' }],
    created_at: isoAgo(17),
  },
  {
    id: 'alrt_ack_1',
    rule_id: 'rule_iam',
    rule_name: 'Manual Behavioral Cloud IAM Rule',
    severity: 'critical',
    status: 'acknowledged',
    kind: 'detection',
    assignee_name: 'Dan Lussier', // Deliberately omits assigned_to to verify Unassigned mismatch fix!
    case_id: 'case_3_id',
    case_number: 3,
    matched_event_count: 3,
    matched_events: [
      {
        headline: 'svc-deploy-ci read 3 production secrets',
        'actor.user.name': 'svc-deploy-ci',
        'src_endpoint.ip': '10.42.18.104',
      },
    ],
    created_at: isoAgo(60),
  },
  {
    id: 'alrt_closed_1',
    rule_id: 'rule_suid',
    rule_name: 'linux_suid_binary_exec',
    severity: 'medium',
    status: 'closed',
    disposition: 'benign',
    kind: 'detection',
    assigned_to: 'u2',
    assignee_name: 'Maya Chen',
    matched_event_count: 4,
    matched_events: [{ headline: 'A backup job used a SUID binary', 'device.hostname': 'ec2-stg-batch-02' }],
    created_at: isoAgo(660),
  },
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
        <Route path="/cases/:id" element={<div data-testid="case-detail-route" />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe('Alerts landing page redesign (NAN-6164)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockState.capabilities.cases = true;
    mockState.permissions = new Set([
      'alerts:view',
      'alerts:acknowledge',
      'alerts:close',
      'alerts:assign',
      'cases:view',
      'cases:edit',
    ]);
    mockApi.listAlertsPage.mockResolvedValue({ alerts: SAMPLE_ALERTS, truncated: false });
    mockApi.listCases.mockResolvedValue({ cases: [] });
    mockApi.bulkAlerts.mockResolvedValue({ affected: 2 });
  });

  it('renders clean header, groups in order with severity-sorted New, repeat folding, folded Closed, and consistent owners', async () => {
    renderAlerts();

    await waitFor(() => {
      expect(screen.getByTestId('alerts-group-new')).toBeTruthy();
    });

    // Clean header: no subtitle, no Refresh button, no status tabs, no alert IDs in list.
    expect(screen.getByRole('heading', { level: 1, name: 'Alerts' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Refresh' })).toBeNull();
    expect(screen.queryByRole('tablist')).toBeNull();
    expect(screen.queryByText('alrt_new_crit')).toBeNull();

    // New group is sorted most severe first (Critical -> High -> Medium) and folds bob.wilson's 2 repeats into 1 row.
    const newGroup = screen.getByTestId('alerts-group-new');
    const newRows = within(newGroup).getAllByTestId('alert-row');
    expect(newRows).toHaveLength(3);
    expect(newRows[0].textContent).toContain('A storage bucket was opened to the public');
    expect(newRows[1].textContent).toContain('u.chen@acme signed in from two continents in 9 minutes');
    expect(newRows[2].textContent).toContain('bob.wilson was refused 47 times across 12 AWS actions');
    expect(within(newRows[2]).getByTestId('alert-repeat-count').textContent).toBe('2 alerts');

    // Acknowledged group displays "You" when assignee_name matches current user (even without assigned_to!) + CASE-3 link.
    const ackGroup = screen.getByTestId('alerts-group-acknowledged');
    expect(ackGroup.textContent).toContain('You');
    expect(ackGroup.textContent).not.toContain('Unassigned');
    const caseLink = within(ackGroup).getByTestId('alert-case-link');
    expect(caseLink.textContent).toBe('CASE-3');
    expect(caseLink.getAttribute('href')).toBe('/cases/case_3_id');

    // Closed group is folded by default with a Show button.
    const closedGroup = screen.getByTestId('alerts-group-closed');
    expect(within(closedGroup).queryAllByTestId('alert-row')).toHaveLength(0);
    expect(within(closedGroup).getByRole('button', { name: 'Show' })).toBeTruthy();

    // Clicking Show reveals Closed alerts.
    fireEvent.click(within(closedGroup).getByRole('button', { name: 'Show' }));
    expect(within(closedGroup).getAllByTestId('alert-row')).toHaveLength(1);
    expect(closedGroup.textContent).toContain('A backup job used a SUID binary');
    expect(closedGroup.textContent).toContain('Maya Chen');
  });

  it('auto-unfolds Closed group when searching and matches headlines, rules, addresses, and CASE IDs', async () => {
    renderAlerts();

    await waitFor(() => {
      expect(screen.getByTestId('alerts-group-closed')).toBeTruthy();
    });

    const search = screen.getByTestId('alerts-search');
    fireEvent.change(search, { target: { value: 'SUID' } });

    await waitFor(() => {
      const closedGroup = screen.getByTestId('alerts-group-closed');
      expect(within(closedGroup).getAllByTestId('alert-row')).toHaveLength(1);
      expect(screen.queryByTestId('alerts-group-new')).toBeNull();
    });

    // Search by CASE-3 matches the linked alert even though CASE-3 is not in raw alert fields.
    fireEvent.change(search, { target: { value: 'CASE-3' } });
    await waitFor(() => {
      const ackGroup = screen.getByTestId('alerts-group-acknowledged');
      expect(within(ackGroup).getAllByTestId('alert-row')).toHaveLength(1);
      expect(screen.queryByTestId('alerts-group-closed')).toBeNull();
    });
  });

  it('selects all folded alert IDs on checkbox tick and runs bulk Acknowledge, Add to case, Close', async () => {
    renderAlerts();

    await waitFor(() => {
      expect(screen.getByTestId('alerts-group-new')).toBeTruthy();
    });

    // Tick the folded bob.wilson row (represents 2 alerts).
    const bobCheckbox = screen.getByRole('checkbox', {
      name: /Select bob\.wilson was refused 47 times/i,
    });
    fireEvent.click(bobCheckbox);

    const bulkBar = screen.getByTestId('alerts-bulk-bar');
    expect(bulkBar.textContent).toContain('2 selected');
    expect(within(bulkBar).getByRole('button', { name: 'Acknowledge' })).toBeTruthy();
    expect(within(bulkBar).getByRole('button', { name: 'Add to case' })).toBeTruthy();
    expect(within(bulkBar).getByRole('button', { name: 'Close' })).toBeTruthy();

    fireEvent.click(within(bulkBar).getByRole('button', { name: 'Acknowledge' }));
    await waitFor(() => {
      expect(mockApi.bulkAlerts).toHaveBeenCalledWith({
        action: 'acknowledge',
        alert_ids: ['alrt_new_med_1', 'alrt_new_med_2'],
      });
    });
  });

  it('hides CASE-# links and bulk Add to case in open-core builds', async () => {
    mockState.capabilities.cases = false;
    renderAlerts();

    await waitFor(() => {
      expect(screen.getByTestId('alerts-group-acknowledged')).toBeTruthy();
    });

    expect(screen.queryByTestId('alert-case-link')).toBeNull();

    const firstCheckbox = screen.getAllByRole('checkbox')[0];
    fireEvent.click(firstCheckbox);
    const bulkBar = screen.getByTestId('alerts-bulk-bar');
    expect(within(bulkBar).queryByRole('button', { name: 'Add to case' })).toBeNull();
    expect(within(bulkBar).getByRole('button', { name: 'Acknowledge' })).toBeTruthy();
  });

  it('hydrates deep-linked URL filters and updates when navigating externally', async () => {
    renderAlerts('/alerts?status=new&severity=high&q=okta');

    await waitFor(() => {
      expect(mockApi.listAlertsPage).toHaveBeenCalledWith(
        expect.objectContaining({
          status: 'new',
          severity: 'high',
          q: 'okta',
          created_after: undefined,
        }),
      );
    });

    fireEvent.click(screen.getByTestId('external-crit-link'));
    await waitFor(() => {
      expect(screen.getByTestId('location-search').textContent).toBe('?severity=critical');
    });
  });

  it('opens inline InspectorCard on row click, supports keyboard stepping, quick Ack, and 1-click Inspect full details (NAN-6151)', async () => {
    mockApi.acknowledgeAlert.mockResolvedValue({ ...SAMPLE_ALERTS[2], status: 'acknowledged' });
    renderAlerts();

    await waitFor(() => {
      expect(screen.getByTestId('alerts-group-new')).toBeTruthy();
    });

    const newGroup = screen.getByTestId('alerts-group-new');
    const newRows = within(newGroup).getAllByTestId('alert-row');
    expect(screen.queryByTestId('alert-inspector-card')).toBeNull();

    // Clicking a row selects it into the inline InspectorCard instead of navigating away.
    fireEvent.click(newRows[0]);
    const card = screen.getByTestId('alert-inspector-card');
    expect(card.textContent).toContain('A storage bucket was opened to the public');
    expect(card.textContent).toContain('s3_bucket_public_read_enabled');
    expect(screen.queryByTestId('alert-detail-route')).toBeNull();

    // Quick Acknowledge fires directly from the inspector card.
    fireEvent.click(within(card).getByRole('button', { name: 'Acknowledge' }));
    await waitFor(() => {
      expect(mockApi.bulkAlerts).toHaveBeenCalledWith({
        action: 'acknowledge',
        alert_ids: ['alrt_new_crit'],
      });
    });

    // ArrowDown steps to the next visible alert; Escape closes the inspector.
    fireEvent.keyDown(window, { key: 'ArrowDown' });
    expect(screen.getByTestId('alert-inspector-card').textContent).toContain('okta_impossible_travel');
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByTestId('alert-inspector-card')).toBeNull();

    // Re-open and click "Inspect full details" to drill into /alerts/:id.
    fireEvent.click(newRows[0]);
    fireEvent.click(screen.getByTestId('alert-inspect-full-btn'));
    expect(await screen.findByTestId('alert-detail-route')).toBeTruthy();
  });

  it('renders linked case number as plain text instead of a link when the user lacks cases:view', async () => {
    mockState.capabilities.cases = true;
    mockState.permissions = new Set(['alerts:view', 'alerts:acknowledge']);
    renderAlerts();

    await waitFor(() => {
      expect(screen.getByTestId('alerts-group-acknowledged')).toBeTruthy();
    });

    const ackGroup = screen.getByTestId('alerts-group-acknowledged');
    expect(within(ackGroup).queryByTestId('alert-case-link')).toBeNull();
    const plainLabel = within(ackGroup).getByTestId('alert-case-label');
    expect(plainLabel.tagName).toBe('SPAN');
    expect(plainLabel.textContent).toBe('CASE-3');
  });
});
