// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6188 Screens 2, 3, 4, 6, 7 (ConnectSource flow):
 * - Product search + nickname matching ("falcon" -> CrowdStrike Falcon FDR)
 * - Empty search / push routes straight into untouched AddFeed (/ingestion/log-sources/new)
 * - AWS Cross-account IAM Role default + optional editable External ID + Generate + Terraform/CFN CodeBlock
 * - Strict non-goals: NO "Copy setup link" or "Copy instructions for admin" buttons
 * - Pre-save live check success (4 checks, Event 1 of N pager, field mapping, unlocked detections, Go live)
 * - Pre-save live check failure (named missing permission, fix steps, pauseable 10s auto-retry, raw error CodeBlock, Edit preserves state)
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const mocks = vi.hoisted(() => ({
  listSpecs: vi.fn(),
  listLogSources: vi.fn(),
  listCredentials: vi.fn(),
  testConnectorFeed: vi.fn(),
  createConnectorFeed: vi.fn(),
  previewDependents: vi.fn(),
  testPullSource: vi.fn(),
  createCredential: vi.fn(),
  deleteCredential: vi.fn(),
  createSourceConfig: vi.fn(),
  deleteSourceConfig: vi.fn(),
  toggleSourceConfig: vi.fn(),
  deploySourceConfig: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/lib/api', () => ({
  api: {
    connectorFeeds: {
      listSpecs: mocks.listSpecs,
      test: mocks.testConnectorFeed,
      create: mocks.createConnectorFeed,
    },
    listLogSources: mocks.listLogSources,
    listCredentials: mocks.listCredentials,
    previewLogSourceDependents: mocks.previewDependents,
    testPullSource: mocks.testPullSource,
    createCredential: mocks.createCredential,
    deleteCredential: mocks.deleteCredential,
    createSourceConfig: mocks.createSourceConfig,
    deleteSourceConfig: mocks.deleteSourceConfig,
    toggleSourceConfig: mocks.toggleSourceConfig,
    deploySourceConfig: mocks.deploySourceConfig,
  },
}));

import { ConnectSource } from './ConnectSource';

const OKTA_SPEC = {
  name: 'okta_system_log',
  display_name: 'Okta System Log',
  credential_provider: 'okta',
  kind: 'collector',
  source_type: 'okta_system_log',
  schedule: '*/2 * * * *',
  config_fields: ['domain'],
  optional_config_fields: [],
  credential_fields: ['api_token'],
  config_field_info: [
    { key: 'domain', label: 'Okta org domain', help: 'Your Okta hostname', placeholder: 'acme.okta.com', choices: [] },
  ],
  credential_field_info: [
    { key: 'api_token', label: 'API token', help: 'Read-only admin token', placeholder: '00abc...', choices: [] },
  ],
};

function renderFlow(initialUrl = '/ingestion/log-sources/connect') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialUrl]}>
        <Routes>
          <Route path="/ingestion/log-sources/connect" element={<ConnectSource />} />
          <Route path="/ingestion/log-sources/new" element={<div data-testid="untouched-add-feed">AddFeed Wizard</div>} />
          <Route path="/ingestion/log-sources/:id" element={<div data-testid="source-detail-landed">Source Detail</div>} />
          <Route path="/ingestion/log-sources/pull-feeds" element={<div data-testid="pull-feeds-landed">Pull Feeds</div>} />
          <Route path="/ingestion/log-sources/cloud-pull" element={<div data-testid="cloud-pull-landed">Cloud Pull</div>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  mocks.listSpecs.mockReset().mockResolvedValue([OKTA_SPEC]);
  mocks.listLogSources.mockReset().mockResolvedValue([]);
  mocks.listCredentials.mockReset().mockResolvedValue({ credentials: [] });
  mocks.previewDependents.mockReset().mockResolvedValue({
    source_types: ['okta_system_log'],
    detections: [
      { id: 'rule_1', name: 'Okta MFA fatigue burst', kind: 'detection_rule', severity: 'high' },
    ],
    saved_searches: [
      { id: 'ss_1', name: 'Okta admin role grants', kind: 'saved_search' },
    ],
    detection_count: 1,
    saved_search_count: 1,
  });
  mocks.testConnectorFeed.mockReset();
  mocks.createConnectorFeed.mockReset();
  mocks.testPullSource.mockReset();
  mocks.createCredential.mockReset().mockResolvedValue({ id: 'cred_pull_1' });
  mocks.deleteCredential.mockReset().mockResolvedValue(undefined);
  mocks.createSourceConfig.mockReset().mockResolvedValue({ id: 'srccfg_1' });
  mocks.deleteSourceConfig.mockReset().mockResolvedValue(undefined);
  mocks.toggleSourceConfig.mockReset().mockResolvedValue({ id: 'srccfg_1', enabled: true });
  mocks.deploySourceConfig.mockReset().mockResolvedValue({ success: true });
  mocks.toast.mockReset();
});

afterEach(() => {
  vi.useRealTimers();
  cleanup();
  vi.clearAllMocks();
});

describe('ConnectSource unified onboarding flow (NAN-6188)', () => {
  it('matches nicknames like "falcon" and routes push/custom choices to untouched AddFeed', async () => {
    renderFlow();

    expect(await screen.findByTestId('connect-recommended-section')).toBeTruthy();

    const search = screen.getByTestId('connect-product-search');
    fireEvent.change(search, { target: { value: 'falcon' } });
    expect(screen.getByTestId('connect-catalog-crowdstrike_fdr')).toBeTruthy();

    // Unmatched search shows clean fallback link straight into untouched AddFeed wizard
    fireEvent.change(search, { target: { value: 'acme-proprietary-appliance-xyz' } });
    expect(screen.getByTestId('connect-no-matches')).toBeTruthy();
    fireEvent.click(screen.getByTestId('connect-fallback-wizard-link'));
    expect(await screen.findByTestId('untouched-add-feed')).toBeTruthy();
  });

  it('defaults AWS to Cross-account IAM Role, optional editable External ID with Generate, Terraform/CFN CodeBlock, and omits forbidden setup-link buttons', async () => {
    renderFlow();

    fireEvent.click(await screen.findByTestId('connect-catalog-aws_cloudtrail'));
    expect(screen.getByTestId('connect-step-configure')).toBeTruthy();

    // Cross-account IAM Role is default
    expect(screen.getByTestId('aws-posture-role').getAttribute('aria-checked')).toBe('true');

    // External ID starts blank and editable on self-hosted; Terraform snippet omits sts:ExternalId when blank
    const extInput = screen.getByTestId('aws-external-id-input') as HTMLInputElement;
    expect(extInput.readOnly).toBe(false);
    expect(extInput.value).toBe('');
    expect(screen.getByTestId('aws-iac-snippets').textContent).not.toContain('sts:ExternalId');

    // Clicking Generate mints nano-* and injects sts:ExternalId into Terraform & CloudFormation snippets
    fireEvent.click(screen.getByTestId('aws-external-id-generate'));
    expect(extInput.value).toMatch(/^nano-/);
    expect(screen.getByTestId('aws-iac-snippets').textContent).toContain('sts:ExternalId');
    expect(screen.getByTestId('aws-iac-snippets').textContent).toContain(extInput.value);

    // Switch to CloudFormation template
    fireEvent.click(screen.getByRole('button', { name: 'CloudFormation' }));
    expect(screen.getByTestId('aws-iac-snippets').textContent).toContain('AWSTemplateFormatVersion');

    // STRICT NON-GOALS: never render "Copy setup link" or "Copy instructions for admin"
    expect(screen.queryByText(/copy setup link/i)).toBeNull();
    expect(screen.queryByText(/copy instructions for admin/i)).toBeNull();
    expect(screen.queryByText(/copy for your admin/i)).toBeNull();
  });

  it('runs pre-save live check for Okta (Screen 4 success: 4 checks, Event 1 of N pager, field mapping, unlocked detections, Go live)', async () => {
    mocks.testConnectorFeed.mockResolvedValue({
      ok: true,
      connector: 'okta_system_log',
      source_type: 'okta_system_log',
      latency_ms: 142,
      checks: [
        { id: 'connect', status: 'passed', title: 'Connection', detail: 'Reached acme.okta.com' },
        { id: 'auth', status: 'passed', title: 'Authentication', detail: 'Token accepted' },
        { id: 'events', status: 'passed', title: 'Events retrieved', detail: 'Pulled 2 recent events' },
        { id: 'parse', status: 'passed', title: 'OCSF parsing', detail: '2/2 events parsed cleanly' },
      ],
      sample_events: [
        {
          raw: { eventType: 'user.session.start', actor: { alternateId: 'alice@acme.com' } },
          field_mappings: [
            { source_field: 'actor.alternateId', nano_field: 'actor.user.email_addr', value: 'alice@acme.com' },
          ],
        },
        {
          raw: { eventType: 'user.mfa.factor.activate', actor: { alternateId: 'bob@acme.com' } },
          field_mappings: [
            { source_field: 'actor.alternateId', nano_field: 'actor.user.email_addr', value: 'bob@acme.com' },
          ],
        },
      ],
      parsed_count: 2,
      total_count: 2,
      newest_event_at: new Date().toISOString(),
      estimated_events_per_day: 4800,
      diagnosis: null,
    });
    mocks.createConnectorFeed.mockResolvedValue({
      id: 'feed_1',
      credential_id: 'cred_1',
      log_sources: [{ action: 'create', log_source_id: 'lsrc_okta_new', log_source_name: 'Okta System Log', lanes: ['okta_system_log'], added_lanes: ['okta_system_log'], parser: 'okta_system_log' }],
    });

    renderFlow();
    fireEvent.click(await screen.findByTestId('connect-catalog-connector:okta_system_log'));

    fireEvent.change(screen.getByTestId('connect-field-domain'), { target: { value: 'acme.okta.com' } });
    fireEvent.change(screen.getByTestId('connect-secret-api_token'), { target: { value: '00secret-token' } });
    fireEvent.click(screen.getByTestId('connect-check-events-btn'));

    // Pre-save check runs WITHOUT calling create
    await waitFor(() => expect(mocks.testConnectorFeed).toHaveBeenCalledTimes(1));
    expect(mocks.createConnectorFeed).not.toHaveBeenCalled();

    expect(await screen.findByTestId('connect-check-success')).toBeTruthy();
    expect(screen.getByTestId('connect-event-pager-label').textContent).toBe('Event 1 of 2');
    expect(screen.getByTestId('connect-field-mappings-table').textContent).toContain('actor.user.email_addr');
    expect(screen.getByTestId('connect-field-mappings-table').textContent).toContain('alice@acme.com');

    // Page to Event 2 of 2
    fireEvent.click(screen.getByTestId('connect-event-next'));
    expect(screen.getByTestId('connect-event-pager-label').textContent).toBe('Event 2 of 2');
    expect(screen.getByTestId('connect-field-mappings-table').textContent).toContain('bob@acme.com');

    // Unlocked detections preview from GET /api/log-sources/dependents-preview
    await waitFor(() =>
      expect(screen.getByTestId('connect-unlocked-dependents').textContent).toContain('Okta MFA fatigue burst'),
    );

    // Go live saves and navigates straight to the new source page
    fireEvent.click(screen.getByTestId('connect-go-live-btn'));
    await waitFor(() => expect(mocks.createConnectorFeed).toHaveBeenCalledTimes(1));
    expect(await screen.findByTestId('source-detail-landed')).toBeTruthy();
  });

  it('surfaces named missing permission without auto-retry on auth 403, collapsible raw error, and intact form state on failure (Screen 6)', async () => {
    mocks.testConnectorFeed.mockResolvedValue({
      ok: false,
      connector: 'okta_system_log',
      source_type: 'okta_system_log',
      latency_ms: 95,
      checks: [
        { id: 'connect', status: 'passed', title: 'Connection', detail: 'Reached acme.okta.com' },
        { id: 'auth', status: 'failed', title: 'Authentication', detail: 'HTTP 403 Forbidden' },
      ],
      sample_events: [],
      parsed_count: 0,
      total_count: 0,
      diagnosis: {
        headline: 'Okta API token lacks System Log read permission',
        summary: 'Okta rejected the request with E0000006 (Access denied).',
        missing_permission: 'Read-only Administrator role',
        fix_steps: [
          'Assign the token owner the Read-only Administrator role in Okta.',
          'Click Retry now once updated.',
        ],
        raw_error: 'HTTP 403 {"errorCode":"E0000006","errorSummary":"You do not have permission"}',
      },
    });

    renderFlow();
    fireEvent.click(await screen.findByTestId('connect-catalog-connector:okta_system_log'));
    fireEvent.change(screen.getByTestId('connect-field-domain'), { target: { value: 'acme.okta.com' } });
    fireEvent.change(screen.getByTestId('connect-secret-api_token'), { target: { value: '00limited' } });
    fireEvent.click(screen.getByTestId('connect-check-events-btn'));

    const failure = await screen.findByTestId('connect-check-failure');
    expect(within(failure).getByTestId('connect-missing-permission').textContent).toContain(
      'Read-only Administrator role',
    );
    expect(within(failure).getByText(/Assign the token owner/i)).toBeTruthy();

    // In-band HTTP 403 / Access denied does NOT auto-retry; manual Retry now still works
    expect(screen.getByTestId('connect-auto-retry-bar').textContent).toContain('Auto-retry disabled');
    expect(screen.queryByTestId('connect-retry-pause-toggle')).toBeNull();

    // Collapsible raw error expands inside CodeBlock
    fireEvent.click(screen.getByTestId('connect-raw-error-toggle'));
    expect(screen.getByText(/"errorCode"/)).toBeTruthy();

    // Retry now triggers a second test call
    fireEvent.click(screen.getByTestId('connect-retry-now-btn'));
    await waitFor(() => expect(mocks.testConnectorFeed).toHaveBeenCalledTimes(2));

    // Edit settings returns cleanly with all form inputs intact
    fireEvent.click(screen.getByTestId('connect-edit-settings-btn'));
    await act(async () => {});
    expect((screen.getByTestId('connect-field-domain') as HTMLInputElement).value).toBe('acme.okta.com');
    expect((screen.getByTestId('connect-secret-api_token') as HTMLInputElement).value).toBe('00limited');
  });

  it('offers pauseable bounded 10s auto-retry on transient upstream 5xx errors', async () => {
    mocks.testConnectorFeed.mockResolvedValue({
      ok: false,
      connector: 'okta_system_log',
      source_type: 'okta_system_log',
      latency_ms: 120,
      checks: [
        { id: 'connect', status: 'failed', title: 'Connection', detail: 'HTTP 503 Service Unavailable' },
      ],
      sample_events: [],
      parsed_count: 0,
      total_count: 0,
      diagnosis: {
        headline: 'Okta API temporarily unavailable',
        summary: 'Upstream returned HTTP 503.',
        missing_permission: null,
        fix_steps: ['Wait for Okta to recover or click Retry now.'],
        raw_error: 'HTTP 503 Service Unavailable',
      },
    });

    renderFlow();
    fireEvent.click(await screen.findByTestId('connect-catalog-connector:okta_system_log'));
    fireEvent.change(screen.getByTestId('connect-field-domain'), { target: { value: 'acme.okta.com' } });
    fireEvent.change(screen.getByTestId('connect-secret-api_token'), { target: { value: '00secret' } });
    fireEvent.click(screen.getByTestId('connect-check-events-btn'));

    await screen.findByTestId('connect-check-failure');
    expect(screen.getByTestId('connect-auto-retry-bar').textContent).toContain('Retrying in');
    fireEvent.click(screen.getByTestId('connect-retry-pause-toggle'));
    expect(screen.getByTestId('connect-auto-retry-bar').textContent).toContain('Auto-retry paused');
  });

  it('defaults CrowdStrike FDR to Access keys, passes default_source_type on cloud-pull Go live, and never fabricates OCSF mapping', async () => {
    mocks.testPullSource.mockResolvedValue({
      ok: true,
      provider: 'crowdstrike_fdr',
      summary: 'Peeked 1 sample message',
      messages_inspected: 1,
      samples: [JSON.stringify({ event_simpleName: 'ProcessRollup2', aid: 'abc123' })],
      latency_ms: 88,
    });
    mocks.deploySourceConfig.mockResolvedValue({
      success: false,
      message: 'Runner reload queued',
    });

    renderFlow();
    fireEvent.click(await screen.findByTestId('connect-catalog-crowdstrike_fdr'));
    expect(screen.getByTestId('aws-posture-keys').getAttribute('aria-checked')).toBe('true');

    fireEvent.change(screen.getByTestId('connect-aws-queue-url'), {
      target: { value: 'https://sqs.us-west-2.amazonaws.com/123456789012/fdr-queue' },
    });
    fireEvent.change(screen.getByLabelText(/Access Key ID/i), { target: { value: 'AKIAFDRTEST' } });
    fireEvent.change(screen.getByLabelText(/Secret Access Key/i), { target: { value: 'secret-fdr' } });
    fireEvent.click(screen.getByTestId('connect-check-events-btn'));

    expect(await screen.findByTestId('connect-check-success')).toBeTruthy();
    // Cloud pull peek NEVER fabricates OCSF mapping table or N/N parsed count
    expect(screen.queryByTestId('connect-field-mappings-table')).toBeNull();
    expect(screen.getByTestId('connect-raw-fields-table').textContent).toContain('ProcessRollup2');
    expect(screen.getByTestId('connect-check-list').textContent).toContain('Parser runs on ingest');

    fireEvent.click(screen.getByTestId('connect-go-live-btn'));
    await waitFor(() => expect(mocks.createSourceConfig).toHaveBeenCalledTimes(1));
    expect(mocks.createSourceConfig).toHaveBeenCalledWith(
      expect.objectContaining({
        config_type: 'crowdstrike_fdr',
        default_source_type: 'crowdstrike_fdr',
      }),
    );
    // Deploy warning surfaced cleanly via toast
    expect(mocks.toast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: expect.stringMatching(/deploy warning/i),
        description: 'Runner reload queued',
        variant: 'destructive',
      }),
    );
  });

  it('rolls back BOTH created source config and inline credential if activation fails', async () => {
    mocks.testPullSource.mockResolvedValue({
      ok: true,
      provider: 'aws_s3',
      summary: 'Queue connected cleanly',
      messages_inspected: 0,
      samples: [],
      latency_ms: 42,
    });
    mocks.toggleSourceConfig.mockRejectedValue(new Error('enable failed'));

    renderFlow();
    fireEvent.click(await screen.findByTestId('connect-catalog-aws_cloudtrail'));
    fireEvent.change(screen.getByTestId('connect-aws-queue-url'), {
      target: { value: 'https://sqs.us-east-1.amazonaws.com/123456789012/ct-queue' },
    });
    fireEvent.change(screen.getByTestId('connect-aws-role-arn'), {
      target: { value: 'arn:aws:iam::123456789012:role/nano-pull' },
    });
    fireEvent.click(screen.getByTestId('connect-check-events-btn'));

    // Empty queue renders honest empty-queue headline (no middle dot) instead of "Live events verified"
    const success = await screen.findByTestId('connect-check-success');
    expect(success).toBeTruthy();
    expect(screen.getByText(/Connection verified — queue is currently empty \(0 events peeked\)/i)).toBeTruthy();

    fireEvent.click(screen.getByTestId('connect-go-live-btn'));
    await waitFor(() => expect(mocks.deleteSourceConfig).toHaveBeenCalledWith('srccfg_1'));
    expect(mocks.deleteCredential).toHaveBeenCalledWith('cred_pull_1');
  });

  it('handles ambient-IAM 403 without auto-retry, offers Save without live check, and shows unverified warning toast', async () => {
    const err = Object.assign(
      new Error(
        'Caller-supplied assume_role_arn with host ambient AWS IAM identity is blocked for test-pull (set NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true)',
      ),
      { status: 403 },
    );
    mocks.testPullSource.mockRejectedValue(err);

    renderFlow();
    fireEvent.click(await screen.findByTestId('connect-catalog-aws_cloudtrail'));
    fireEvent.change(screen.getByTestId('connect-aws-queue-url'), {
      target: { value: 'https://sqs.us-east-1.amazonaws.com/123456789012/ct-queue' },
    });
    fireEvent.change(screen.getByTestId('connect-aws-role-arn'), {
      target: { value: 'arn:aws:iam::123456789012:role/nano-pull' },
    });
    fireEvent.click(screen.getByTestId('connect-check-events-btn'));

    await screen.findByTestId('connect-check-failure');
    expect(screen.getByTestId('connect-auto-retry-bar').textContent).toContain('Auto-retry disabled');
    const skipPeekBtn = screen.getByTestId('connect-go-live-without-peek-btn');
    expect(skipPeekBtn.textContent).toContain('Save without live check');
    fireEvent.click(skipPeekBtn);
    await waitFor(() => expect(mocks.createSourceConfig).toHaveBeenCalledTimes(1));
    expect(mocks.toast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: expect.stringMatching(/saved \(not yet verified\)/i),
        description: expect.stringMatching(/NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true/),
      }),
    );
  });

  it('sends azure_tenant_id/azure_client_id/azure_client_secret, checkpoint_container, and checkpoint_account for Azure Event Hubs', async () => {
    mocks.testPullSource.mockResolvedValue({
      ok: true,
      provider: 'azure_event_hubs',
      summary: 'Connected',
      messages_inspected: 0,
      samples: [],
      latency_ms: 55,
    });

    renderFlow();
    fireEvent.change(await screen.findByTestId('connect-product-search'), {
      target: { value: 'event hubs' },
    });
    fireEvent.click(screen.getByTestId('connect-catalog-azure_event_hubs'));

    fireEvent.change(screen.getByLabelText(/Namespace/i), {
      target: { value: 'prod-sec.servicebus.windows.net' },
    });
    fireEvent.change(screen.getByLabelText(/Event Hub name/i), {
      target: { value: 'insights-logs-signinlogs' },
    });
    fireEvent.change(screen.getByTestId('connect-az-checkpoint'), {
      target: { value: 'nano-eh-checkpoints' },
    });
    fireEvent.change(screen.getByTestId('connect-az-checkpoint-account'), {
      target: { value: 'nanoseccheckpoints01' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Entra ID App' }));
    fireEvent.change(screen.getByLabelText(/Tenant ID/i), { target: { value: 'tenant-1' } });
    fireEvent.change(screen.getByLabelText(/Client ID/i), { target: { value: 'client-1' } });
    fireEvent.change(screen.getByLabelText(/Client Secret/i), { target: { value: 'secret-1' } });

    fireEvent.click(screen.getByTestId('connect-check-events-btn'));
    await waitFor(() => expect(mocks.testPullSource).toHaveBeenCalledTimes(1));
    expect(mocks.testPullSource).toHaveBeenCalledWith(
      expect.objectContaining({
        config_type: 'azure_event_hubs',
        connection_config: expect.objectContaining({
          checkpoint_container: 'nano-eh-checkpoints',
          checkpoint_account: 'nanoseccheckpoints01',
        }),
        inline_credential: {
          azure_tenant_id: 'tenant-1',
          azure_client_id: 'client-1',
          azure_client_secret: 'secret-1',
        },
      }),
    );
  });
});
