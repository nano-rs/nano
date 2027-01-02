// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { CloudDossierResponse, CloudOverviewResponse } from '@/lib/api/types';
import { parseCloudQuery, setCloudArgs } from '@/lib/npl-pipeline';
import { CloudOverviewView } from './index';
import { CloudPrincipalDossier } from '../cloud-dossier';
import {
  buildCloudAccountClause,
  buildCloudActionClause,
  buildCloudActorClause,
  buildCloudAnomalyPivotQuery,
  buildCloudErrorCodeClause,
  buildCloudResourceClause,
  buildCloudServiceClause,
} from './pivots';

const apiMocks = vi.hoisted(() => ({
  getCloudOverview: vi.fn(),
  getCloudDossier: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  api: {
    getCloudOverview: apiMocks.getCloudOverview,
    getCloudDossier: apiMocks.getCloudDossier,
  },
  ApiClientError: class extends Error {},
}));

vi.mock('@/enterprise/components/risk/RiskSheetLauncher', () => ({
  RiskSheetLauncher: ({ children }: { children: (open: (() => void) | null) => React.ReactNode }) =>
    children(null),
}));

vi.mock('@/hooks/useSchemaFieldMap', async () => {
  const { schemaFieldMap } = await import('@/lib/schema-fields');
  return {
    useSchemaFieldMap: () => ({
      ...schemaFieldMap('ocsf'),
      ready: true,
      unresolved: false,
      error: false,
      unresolvedReason: null,
      retry: () => {},
      guard: <A extends unknown[]>(fn: (...a: A) => void) => fn,
    }),
  };
});

const TIME_RANGE = {
  start: '2026-12-30T14:00:00Z',
  end: '2026-12-31T14:00:00Z',
};

const FULL_OVERVIEW: CloudOverviewResponse = {
  header: {
    org: 'Mizan',
    org_id: 'default',
    window_label: '24h',
    accounts: 2,
    principals: 2,
    regions: 1,
    providers: [{ id: 'azure', label: 'AZURE', events: 210 }],
    events_total: 210,
    events_failed: 12,
    events_denied: 4,
    open_alerts: { critical: 1, high: 1, medium: 1 },
    posture_score: 72,
    posture_delta: 0,
    posture_reason: '4 denied cloud calls in window',
  },
  accounts: [
    {
      id: 'sub-mizan-2',
      name: 'sub-mizan-2',
      provider: 'azure',
      events: 150,
      risk: 60,
      band: 'high',
      delta: 0,
      alerts: 1,
      principals: 2,
      regions: 1,
      top_principal: 'sarah@mizan.example',
      top_principal_risk: 70,
    },
  ],
  risky_principals: [
    {
      id: 'sarah@mizan.example',
      type: 'user',
      account: 'sub-mizan-2',
      risk: 70,
      band: 'high',
      delta: 0,
      events_24h: 112,
      reasons: ['4 access denied calls'],
      last_seen: '2026-12-31T13:55:00Z',
      sparkline: [2, 4, 8, 12],
    },
  ],
  timeline: {
    label: '24h',
    buckets: 48,
    lanes: [{ id: 'sub-mizan-2', label: 'sub-mizan-2', accent: '#3b82f6' }],
    points: [[10, 'sub-mizan-2', 5]],
    markers: [],
  },
  anomalies: [
    {
      id: '01950000-0000-7000-8000-000000000001',
      at: '2026-12-31T13:50:00Z',
      severity: 'critical',
      kind: 'detection',
      title: 'Principal Escalation',
      detail: 'Elevated role granted',
      principal: 'sarah@mizan.example',
      account: 'sub-mizan-2',
      service: 'microsoft.graph',
    },
    {
      id: '01950000-0000-7000-8000-000000000002',
      at: '2026-12-31T13:45:00Z',
      severity: 'high',
      kind: 'detection',
      title: 'Entra Sign-in Spike',
      detail: 'Burst of failed sign-ins',
      principal: null,
      account: null,
      service: 'Entra ID',
    },
    {
      id: '01950000-0000-7000-8000-000000000003',
      at: '2026-12-31T13:40:00Z',
      severity: 'medium',
      kind: 'detection',
      title: 'Subscription Policy Change',
      detail: 'Account-scoped policy drift',
      principal: null,
      account: 'sub-mizan-2',
      service: null,
    },
    {
      id: '01950000-0000-7000-8000-000000000004',
      at: '2026-12-31T13:35:00Z',
      severity: 'low',
      kind: 'detection',
      title: 'Orphan Finding With Only ID',
      detail: 'No principal/account/service metadata',
      principal: null,
      account: null,
      service: null,
    },
  ],
  service_health: [
    {
      id: 'Entra ID',
      label: 'Entra ID',
      events: 74,
      errors: 5,
      error_rate: 5 / 74,
      delta: 0,
      accent: '#3b82f6',
      status: 'bad',
      top_error: 'AADSTS50053',
      trend: [1, 2, 3],
    },
    {
      id: 'unknown',
      label: 'unknown',
      events: 3,
      errors: 0,
      error_rate: 0,
      delta: 0,
      accent: '#10b981',
      status: 'ok',
      top_error: null,
      trend: [0, 1, 2],
    },
  ],
  changes: [
    {
      at: '2026-12-31T13:52:00Z',
      kind: 'permission_change',
      severity: 'high',
      account: 'sub-mizan-2',
      actor: 'alice',
      action: 'UpdateRoleAssignment',
      target: 'AdminRole',
      detail: null,
    },
    {
      at: '2026-12-31T13:51:00Z',
      kind: 'create',
      severity: 'low',
      account: 'default',
      actor: 'bob',
      action: 'CreateAppRegistration',
      target: '',
      detail: null,
    },
  ],
};

const FULL_DOSSIER: CloudDossierResponse = {
  identity: {
    id: 'sarah@mizan.example',
    principal_type: 'user',
    arn: null,
    account: 'sub-mizan-1',
    account_name: 'sub-mizan-1',
    first_seen: '2026-12-30T14:00:00Z',
    last_seen: '2026-12-31T13:55:00Z',
    created_by: null,
    key_age_days: null,
    mfa: false,
    mfa_policy_required: true,
    console: true,
    api_only: false,
    assumed_roles: ['GlobalAdminRole'],
    groups: [],
    tags: [],
    user_agents: [],
    ips: [
      {
        ip: '198.51.100.42',
        first_seen: '2026-12-30T14:00:00Z',
        last_seen: '2026-12-31T13:55:00Z',
        event_count: 10,
        geo: null,
        asn: null,
        anomaly: null,
        risk: null,
      },
    ],
  },
  risk: { score: 65, band: 'high', delta: 0, factors: [] },
  facets: {
    provider: [{ name: 'azure', count: 10, anomaly: false }],
    service: [],
    region: [],
    account: [],
    resource_type: [],
    change_type: [],
  },
  assume_chain: {
    origin_label: 'sarah@mizan.example',
    origin_account: 'sub-mizan-1',
    origin_ip: '198.51.100.42',
    origin_first_at: '2026-12-30T14:00:00Z',
    origin_note: null,
    hops: [],
    key_actions: [
      {
        at: '2026-12-31T13:50:00Z',
        role: 'sarah@mizan.example',
        action: 'AddMemberToRole',
        target: 'DirectoryAdmins',
        severity: 'high',
        detail: null,
      },
    ],
  },
  timeline: { label: '24h', buckets: 45, lanes: [], points: [], markers: [] },
  regions: [{ id: 'eastus', label: null, count: 10, anomaly: null, new_for_principal: false }],
  top_actions: [
    {
      name: 'UserLoggedIn',
      count: 8,
      errors: 2,
      service: 'Entra ID',
      principal: 'sarah@mizan.example',
      sensitive: false,
      anomaly: false,
    },
  ],
  top_resources: [
    {
      arn: 'kv-prod-secrets',
      type: 'KeyVault',
      account: 'sub-mizan-1',
      changes: 4,
      last_at: '2026-12-31T13:50:00Z',
      severity: 'high',
      spark: [],
      touched: ['GetSecret'],
    },
  ],
  auth_posture: {
    total_principals: 1,
    with_mfa: 0,
    without_mfa: 1,
    privileged_without_mfa: 1,
    privileged_calls_without_mfa: 4,
    console_logins: 5,
    console_logins_without_mfa: 2,
    api_key_only_principals: 0,
    oldest_key_days: 0,
    principals: [],
  },
  error_rate: {
    events_total: 10,
    events_allowed: 6,
    events_failed: 4,
    events_denied: 2,
    top_errors: [
      { code: 'AADSTS50053', count: 2, pct: 0.2, severity: 'high' },
      { code: 'HTTP_404', count: 1, pct: 0.1, severity: 'medium' },
      { code: 'FAILURE', count: 1, pct: 0.1, severity: 'high' },
    ],
  },
  stream: [],
  window_label: '24h',
};

afterEach(() => {
  cleanup();
  apiMocks.getCloudOverview.mockReset();
  apiMocks.getCloudDossier.mockReset();
});

describe('parseCloudQuery and setCloudArgs', () => {
  it('extracts baseQuery, provider, account, and principal and supports clearing args', () => {
    expect(
      parseCloudQuery('metadata.log_source="mizan_cloud" | cloud provider=azure account="sub-1" principal="alice@corp.com"')
    ).toEqual({
      baseQuery: 'metadata.log_source="mizan_cloud"',
      provider: 'azure',
      account: 'sub-1',
      principal: 'alice@corp.com',
    });

    expect(parseCloudQuery('| cloud')).toEqual({
      baseQuery: null,
      provider: null,
      account: null,
      principal: null,
    });
    expect(parseCloudQuery('* | cloud account=123456789012')).toEqual({
      baseQuery: null,
      provider: null,
      account: '123456789012',
      principal: null,
    });
    // P2-2: preserve pre-cloud `| where ...` stages instead of stopping at the first pipe.
    expect(
      parseCloudQuery(
        'metadata.log_source="mizan_cloud" | where status="Failure" | cloud provider=azure'
      )
    ).toEqual({
      baseQuery: 'metadata.log_source="mizan_cloud" | where status="Failure"',
      provider: 'azure',
      account: null,
      principal: null,
    });

    expect(
      setCloudArgs('metadata.log_source="mizan_cloud" | cloud account="sub-1"', { account: null })
    ).toBe('metadata.log_source="mizan_cloud" | cloud');
  });
});

describe('OCSF cloud pivot clause builders', () => {
  it('emits accurate multi-field OCSF clauses and rejects synthetic placeholders', () => {
    expect(buildCloudServiceClause('Entra ID', true)).toBe(
      '(api.service.name="Entra ID" OR metadata.product.name="Entra ID" OR metadata.log_source="Entra ID")'
    );
    expect(buildCloudServiceClause('unknown', true)).toBeNull();
    expect(buildCloudActorClause('sarah@mizan.example', true)).toBe(
      '(actor.user.name="sarah@mizan.example" OR user.name="sarah@mizan.example" OR actor.user.uid="sarah@mizan.example" OR user.uid="sarah@mizan.example")'
    );
    expect(buildCloudAccountClause('sub-mizan-1', true)).toBe(
      '(cloud.account.uid="sub-mizan-1" OR cloud.account.name="sub-mizan-1")'
    );
    expect(buildCloudAccountClause('default', true)).toBeNull();
    expect(buildCloudResourceClause('AdminRole', true)).toBe(
      '(resources.name="AdminRole" OR resources.uid="AdminRole")'
    );
    expect(buildCloudActionClause('UserLoggedIn', true)).toBe(
      '(api.operation="UserLoggedIn" OR activity_name="UserLoggedIn")'
    );
    expect(buildCloudErrorCodeClause('AADSTS50053', true)).toBe(
      '(api.response.error="AADSTS50053" OR status_detail="AADSTS50053" OR status_code="AADSTS50053" OR event.status_code="AADSTS50053" OR status="AADSTS50053")'
    );
    expect(buildCloudErrorCodeClause('HTTP_404', true)).toBe(
      '(http_response.code=404 OR api.response.code=404 OR status_code="404" OR status_detail="404")'
    );
    expect(buildCloudErrorCodeClause('FAILURE', true)).toBe(
      '(status_id=2 OR status="Failure" OR status_detail="FAILURE")'
    );
    expect(buildCloudErrorCodeClause('403', true)).toBe(
      '(api.response.error="403" OR status_detail="403" OR status_code="403" OR http_response.code=403 OR status="403")'
    );
    // P1-5: title-only anomaly fallback uses `dataset=signals "<title>"` for CH + NanoStore parity.
    expect(
      buildCloudAnomalyPivotQuery(
        {
          id: '',
          at: '2026-12-31T13:00:00Z',
          severity: 'high',
          kind: 'detection',
          title: 'GuardDuty Alert',
          detail: '',
          principal: null,
          account: null,
          service: null,
        },
        'metadata.log_source="mizan_cloud" | cloud',
        true
      )
    ).toBe('dataset=signals "GuardDuty Alert"');
    // P2-4: real Kubernetes/GCP `"default"` service account principal must still open dossier.
    expect(
      buildCloudAnomalyPivotQuery(
        {
          id: 'f-k8s-1',
          at: '2026-12-31T13:00:00Z',
          severity: 'high',
          kind: 'detection',
          title: 'K8s Default SA Escalation',
          detail: '',
          principal: 'default',
          account: null,
          service: null,
        },
        'metadata.log_source="k8s_audit" | cloud',
        true
      )
    ).toBe('metadata.log_source="k8s_audit" | cloud principal=default');
  });
});

describe('CloudOverviewView scoping and chart drill-downs', () => {
  it('passes base query, provider, and account to api.getCloudOverview, shows active account chip, and emits valid queries for every chart click', async () => {
    apiMocks.getCloudOverview.mockImplementation((req) =>
      Promise.resolve({ ...FULL_OVERVIEW, section: req.fetch })
    );
    const onSetQuery = vi.fn();

    render(
      <TooltipProvider>
        <CloudOverviewView
          timeRange={TIME_RANGE}
          query='metadata.log_source="mizan_cloud" | cloud provider=azure account="sub-mizan-1"'
          onSetQuery={onSetQuery}
        />
      </TooltipProvider>
    );

    await waitFor(() => expect(screen.getByText('Principal Escalation')).toBeTruthy());

    // 1. Every progressive section request carries base query, provider, and account.
    expect(apiMocks.getCloudOverview).toHaveBeenCalled();
    for (const [req] of apiMocks.getCloudOverview.mock.calls) {
      expect(req.query).toBe('metadata.log_source="mizan_cloud"');
      expect(req.provider).toBe('azure');
      expect(req.account).toBe('sub-mizan-1');
    }

    // 2. Top strip displays active account chip and clearing it preserves base query + provider.
    expect(screen.getByText('sub-mizan-1')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Clear account scope' }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" | cloud provider=azure'
    );

    // 3. AccountsGrid tile scopes `| cloud account=...` preserving base query.
    fireEvent.click(screen.getByRole('button', { name: /sub-mizan-2.*150/ }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" | cloud provider=azure account="sub-mizan-2"'
    );

    // 4. CrossAccountTimeline lane label scopes `| cloud account=...`.
    const timelineLaneButton = screen
      .getAllByTitle('Scope overview to account sub-mizan-2')
      .find((el) => el.textContent?.trim() === 'sub-mizan-2');
    expect(timelineLaneButton).toBeTruthy();
    fireEvent.click(timelineLaneButton!);
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" | cloud provider=azure account="sub-mizan-2"'
    );

    // 5. RiskyPrincipals row pivots to CloudPrincipalDossier preserving base query.
    fireEvent.click(screen.getByTitle('sarah@mizan.example · sub-mizan-2'));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" | cloud provider=azure account="sub-mizan-1" principal="sarah@mizan.example"'
    );

    // 6. AnomalyFeed: EVERY anomaly row triggers a real, valid query (zero dead clicks!).
    fireEvent.click(screen.getByRole('button', { name: /Principal Escalation/ }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" | cloud provider=azure account="sub-mizan-1" principal="sarah@mizan.example"'
    );

    fireEvent.click(screen.getByRole('button', { name: /Entra Sign-in Spike/ }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (api.service.name="Entra ID" OR metadata.product.name="Entra ID" OR metadata.log_source="Entra ID")'
    );

    fireEvent.click(screen.getByRole('button', { name: /Subscription Policy Change/ }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" | cloud provider=azure account="sub-mizan-2"'
    );

    fireEvent.click(screen.getByRole('button', { name: /Orphan Finding With Only ID/ }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'dataset=signals id="01950000-0000-7000-8000-000000000004"'
    );

    // 7. ServiceHealth: Entra ID uses multi-field OCSF clause; synthetic "unknown" is disabled.
    const entraBtn = screen
      .getAllByTitle('Filter events for Entra ID')
      .find((el) => el.textContent?.includes('AADSTS50053'));
    expect(entraBtn).toBeTruthy();
    fireEvent.click(entraBtn!);
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (api.service.name="Entra ID" OR metadata.product.name="Entra ID" OR metadata.log_source="Entra ID")'
    );
    const unknownBtn = screen.getByRole('button', { name: /unknown/ });
    expect((unknownBtn as HTMLButtonElement).disabled).toBe(true);

    // 8. TopChanges: actor/target/real account emit OCSF OR clauses; empty target hides arrow;
    //    synthetic "default" account is non-interactive text.
    fireEvent.click(screen.getByRole('button', { name: 'alice' }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (actor.user.name="alice" OR user.name="alice" OR actor.user.uid="alice" OR user.uid="alice")'
    );
    fireEvent.click(screen.getByRole('button', { name: 'AdminRole' }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (resources.name="AdminRole" OR resources.uid="AdminRole")'
    );
    fireEvent.click(screen.getByTitle('Filter events for account sub-mizan-2'));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (cloud.account.uid="sub-mizan-2" OR cloud.account.name="sub-mizan-2")'
    );
    // Only the row with non-empty target renders the arrow `→`
    expect(screen.getAllByText('→').length).toBe(1);
    // Synthetic "default" account in TopChanges is non-interactive muted text, not a button
    expect(screen.queryByTitle('Filter events for account default')).toBeNull();
    expect(screen.getAllByText('default').some((el) => el.tagName === 'SPAN')).toBe(true);
  });
});

describe('CloudPrincipalDossier scoping and chart drill-downs', () => {
  it('passes base query to api.getCloudDossier and emits accurate OCSF pivot queries for every card', async () => {
    apiMocks.getCloudDossier.mockResolvedValue(FULL_DOSSIER);
    const onSetQuery = vi.fn();

    render(
      <TooltipProvider>
        <CloudPrincipalDossier
          principal="sarah@mizan.example"
          timeRange={TIME_RANGE}
          query='metadata.log_source="mizan_cloud" | cloud provider=azure account="sub-mizan-1" principal="sarah@mizan.example"'
          onSetQuery={onSetQuery}
        />
      </TooltipProvider>
    );

    await waitFor(() => expect(screen.getByText('AADSTS50053')).toBeTruthy());

    expect(apiMocks.getCloudDossier).toHaveBeenCalledWith(
      expect.objectContaining({
        principal: 'sarah@mizan.example',
        account: 'sub-mizan-1',
        provider: 'azure',
        query: 'metadata.log_source="mizan_cloud"',
      }),
      expect.any(Object)
    );

    // ErrorRate pivots match multi-field error_code extraction
    const errBtn = screen.getByRole('button', { name: /AADSTS50053/ });
    expect(errBtn.getAttribute('title')).toBe('Filter events with error AADSTS50053');
    fireEvent.click(errBtn);
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (api.response.error="AADSTS50053" OR status_detail="AADSTS50053" OR status_code="AADSTS50053" OR event.status_code="AADSTS50053" OR status="AADSTS50053")'
    );

    fireEvent.click(screen.getByRole('button', { name: /HTTP_404/ }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (http_response.code=404 OR api.response.code=404 OR status_code="404" OR status_detail="404")'
    );

    fireEvent.click(screen.getByRole('button', { name: /FAILURE/ }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (status_id=2 OR status="Failure" OR status_detail="FAILURE")'
    );

    // TopActions & AssumeRoleChain actions emit api.operation OR activity_name
    fireEvent.click(screen.getByRole('button', { name: /UserLoggedIn/ }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (api.operation="UserLoggedIn" OR activity_name="UserLoggedIn")'
    );

    fireEvent.click(screen.getByRole('button', { name: 'AddMemberToRole' }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (api.operation="AddMemberToRole" OR activity_name="AddMemberToRole")'
    );

    // AssumeRoleChain target & TopResources emit resources.name OR resources.uid
    fireEvent.click(screen.getByRole('button', { name: 'DirectoryAdmins' }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (resources.name="DirectoryAdmins" OR resources.uid="DirectoryAdmins")'
    );

    fireEvent.click(screen.getByRole('button', { name: /kv-prod-secrets/ }));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (resources.name="kv-prod-secrets" OR resources.uid="kv-prod-secrets")'
    );

    // RegionsStrip emits cloud.region with clean OCSF tooltip
    const regBtn = screen.getByRole('button', { name: /eastus/ });
    expect(regBtn.getAttribute('title')).toBe('Filter events in region eastus');
    fireEvent.click(regBtn);
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" cloud.region="eastus"'
    );
  });

  it('disables synthetic "default" account in IdentityHeader and routes Stream error/default clicks safely', async () => {
    apiMocks.getCloudDossier.mockResolvedValue({
      ...FULL_DOSSIER,
      identity: {
        ...FULL_DOSSIER.identity,
        account: 'default',
        account_name: null,
      },
      stream: [
        {
          id: 'ev-stream-1',
          ts: '2026-12-31T13:55:00Z',
          provider: 'azure',
          service: 'Entra ID',
          event_name: 'UserLoggedIn',
          type: 'auth',
          user: 'sarah@mizan.example',
          account: 'default',
          region: 'eastus',
          source_ip: '198.51.100.42',
          resource: null,
          error_code: 'AADSTS50053',
          interesting: false,
          summary: {
            error_code: 'AADSTS50053',
            account: 'default',
          },
          detail: {},
        },
      ],
    });
    const onSetQuery = vi.fn();

    render(
      <TooltipProvider>
        <CloudPrincipalDossier
          principal="sarah@mizan.example"
          timeRange={TIME_RANGE}
          query='metadata.log_source="mizan_cloud" | cloud principal="sarah@mizan.example"'
          onSetQuery={onSetQuery}
        />
      </TooltipProvider>
    );

    await waitFor(() =>
      expect(screen.getByTitle('Filter by status=AADSTS50053')).toBeTruthy()
    );

    // P1-4: IdentityHeader must NOT render a clickable button for synthetic "default" account.
    expect(screen.queryByTitle('Filter search by this account')).toBeNull();

    // P1-4: Stream `error_code` click routes `status` through `buildCloudErrorCodeClause`.
    fireEvent.click(screen.getByTitle('Filter by status=AADSTS50053'));
    expect(onSetQuery).toHaveBeenLastCalledWith(
      'metadata.log_source="mizan_cloud" (api.response.error="AADSTS50053" OR status_detail="AADSTS50053" OR status_code="AADSTS50053" OR event.status_code="AADSTS50053" OR status="AADSTS50053")'
    );

    // P1-4: Stream `account=default` click must NOT fall through to emit `cloud.account.uid="default"`.
    const callCountBefore = onSetQuery.mock.calls.length;
    fireEvent.click(screen.getByTitle('Filter by cloud.account.uid=default'));
    expect(onSetQuery.mock.calls.length).toBe(callCountBefore);
  });
});
