// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
/**
 * Cloud pull owns pull-source setup & management (AWS S3 + SQS, SQS, GCP
 * Pub/Sub, Azure Event Hubs, Kafka, CrowdStrike FDR) with a clean table,
 * inline non-destructive Test, one-click Pause/Start, and unified edit/create
 * CloudPullSetup drawer. All saved credentials (cloud + 3rd-party connectors)
 * live centrally under the Credentials tab (IngestCredentials).
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const perms = vi.hoisted(() => ({ granted: null as Set<string> | null }));
const calls = vi.hoisted(() => ({
  listSourceConfigs: vi.fn(),
  rotateCredential: vi.fn(),
  listCredentialVersions: vi.fn(async () => ({ versions: [] })),
  listFeeds: vi.fn(async () => [] as unknown[]),
  testPullSource: vi.fn(),
  toggleSourceConfig: vi.fn(),
  deploySourceConfig: vi.fn(),
  undeploySourceConfig: vi.fn(),
  deleteSourceConfig: vi.fn(),
}));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: (p: string) => perms.granted === null || perms.granted.has(p) }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/lib/api', () => ({
  ApiClientError: class extends Error { status?: number },
  api: {
    listSourceConfigs: calls.listSourceConfigs,
    listCredentials: async () => ({
      credentials: [
        { id: 'cred_aws', name: 'AWS prod', provider: 'aws_s3', active_version: 2, created_at: '', updated_at: '' },
        { id: 'cred_okta', name: 'Okta prod', provider: 'okta', active_version: 1, created_at: '', updated_at: '' },
      ],
    }),
    ingestTokens: {
      list: async () => ({ tokens: [], install_token: { state: 'active' } }),
    },
    getIngestEndpoint: async () => ({ hostname: 'ingest.example.com' }),
    connectorFeeds: {
      list: calls.listFeeds,
      listSpecs: async () => [{ name: 'okta_system_log', display_name: 'Okta System Log', credential_provider: 'okta', source_type: 'okta', schedule: '*/2 * * * *', config_fields: ['OKTA_DOMAIN'], optional_config_fields: [], credential_fields: ['API_TOKEN'] }],
    },
    rotateCredential: calls.rotateCredential,
    listCredentialVersions: calls.listCredentialVersions,
    testPullSource: calls.testPullSource,
    toggleSourceConfig: calls.toggleSourceConfig,
    deploySourceConfig: calls.deploySourceConfig,
    undeploySourceConfig: calls.undeploySourceConfig,
    deleteSourceConfig: calls.deleteSourceConfig,
  },
}));
import { CloudPull } from './CloudPull';
import { IngestCredentials } from './IngestCredentials';
import { ingestionHomeFor } from '@/lib/ingestion-paths';

const DEFAULT_CONFIGS = [
  {
    id: 'a',
    name: 'CloudTrail bucket',
    config_type: 'aws_s3',
    enabled: true,
    deployed: true,
    events_24h: 1200,
    credential_id: 'cred_aws',
    connection_config: {
      sqs_queue_url: 'https://sqs.us-east-1.amazonaws.com/123456789012/s3-notifications',
      region: 'us-east-1',
    },
    created_at: '',
    updated_at: '2026-11-29T00:00:00Z',
  },
  {
    id: 'b',
    name: 'Audit topic',
    config_type: 'kafka',
    enabled: false,
    deployed: false,
    connection_config: {
      bootstrap_servers: 'kafka.internal:9092',
      topics: ['security-audit'],
    },
    created_at: '',
    updated_at: '2026-11-29T00:00:00Z',
  },
  {
    id: 'c',
    name: 'HEC listener',
    config_type: 'splunk_hec',
    enabled: true,
    deployed: true,
    connection_config: {},
    created_at: '',
    updated_at: '2026-11-29T00:00:00Z',
  },
  {
    id: 'srcfg_1g000000000000000000000005',
    name: 'GCP Pub/Sub',
    config_type: 'gcp_pubsub',
    enabled: false,
    deployed: false,
    connection_config: { project: '', subscription: '' },
    created_at: '',
    updated_at: '2026-11-29T00:00:00Z',
  },
];

beforeEach(() => {
  calls.listSourceConfigs.mockResolvedValue(DEFAULT_CONFIGS);
  calls.toggleSourceConfig.mockResolvedValue({});
  calls.deploySourceConfig.mockResolvedValue({ success: true, message: 'Deployed' });
  calls.undeploySourceConfig.mockResolvedValue({ success: true, message: 'Undeployed' });
});

afterEach(() => {
  cleanup();
  perms.granted = null;
  vi.clearAllMocks();
});

function renderCloudPull(path = '/ingestion/log-sources/cloud-pull') {
  return render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={[path]}><CloudPull /></MemoryRouter>
    </QueryClientProvider>,
  );
}

function renderCredentials(path = '/ingestion/log-sources/credentials') {
  return render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={[path]}><IngestCredentials /></MemoryRouter>
    </QueryClientProvider>,
  );
}

it('lists only pull transports with targets, credentials, human status, and opens CloudPullSetup for add & edit', async () => {
  renderCloudPull();
  const sources = await screen.findByTestId('cloud-pull-sources');
  expect(await within(sources).findByText('CloudTrail bucket')).toBeTruthy();
  expect(within(sources).getByText('s3-notifications · us-east-1')).toBeTruthy();
  expect(within(sources).getByText('AWS prod')).toBeTruthy();
  expect(within(sources).getByText('Audit topic')).toBeTruthy();
  expect(within(sources).getByText('security-audit @ kafka.internal:9092')).toBeTruthy();
  expect(within(sources).queryByText('HEC listener')).toBeNull();
  // Unconfigured OOTB DB seed shells with empty target stay hidden.
  expect(within(sources).queryByText('GCP Pub/Sub')).toBeNull();
  // No bottom credentials block and no legacy Vector "Deployed" jargon filter.
  expect(screen.queryByTestId('credentials-manager')).toBeNull();
  expect(within(sources).queryByRole('button', { name: /Deployed/ })).toBeNull();

  expect(screen.getByRole('link', { name: 'Cloud pull' }).getAttribute('aria-current')).toBe('page');
  expect(screen.getByRole('link', { name: 'Credentials' }).getAttribute('href')).toBe('/ingestion/log-sources/credentials');
  expect(screen.getByRole('link', { name: '3rd-Party Feeds' }).getAttribute('href')).toBe('/ingestion/log-sources/pull-feeds');
  // UI-023: no redundant "Saved credentials" header button; credential names in the table link to their record.
  expect(screen.queryByRole('link', { name: /Saved credentials/ })).toBeNull();
  expect(within(sources).getByRole('link', { name: 'AWS prod' }).getAttribute('href')).toBe('/ingestion/log-sources/credentials?cred=cred_aws');

  // Clicking a row opens the unified edit drawer (with Advanced routing tucked as a secondary link).
  fireEvent.click(within(sources).getByTestId('pull-source-row-a'));
  const editSheet = await screen.findByTestId('cloud-pull-setup-sheet');
  expect(within(editSheet).getByText('CloudTrail bucket')).toBeTruthy();
  expect(within(editSheet).getByTestId('cloud-pull-advanced-routing-link').getAttribute('href')).toBe('/ingestion/log-sources/inputs/a');
  expect(within(editSheet).getByTestId('save-pull-button').textContent).toContain('Save & apply');

  // Header Add button opens the create flow.
  fireEvent.click(within(editSheet).getByRole('button', { name: 'Cancel' }));
  fireEvent.click(screen.getByTestId('cloud-pull-header-add'));
  const addSheet = await screen.findByTestId('cloud-pull-setup-sheet');
  expect(within(addSheet).getByTestId('cloud-pull-setup')).toBeTruthy();
  expect(within(addSheet).getByTestId('test-pull-button')).toBeTruthy();
  expect(within(addSheet).getByTestId('save-pull-button').textContent).toContain('Save & start pulling');
});

it('runs inline non-destructive Test from a row and pauses/starts in one click', async () => {
  calls.testPullSource.mockResolvedValue({
    ok: true,
    latency_ms: 64,
    provider: 'aws_s3',
    summary: 'Connected · peeked 1 sample',
    samples: ['{"eventName":"ConsoleLogin"}'],
    messages_inspected: 1,
  });

  renderCloudPull();
  const sources = await screen.findByTestId('cloud-pull-sources');
  await within(sources).findByText('CloudTrail bucket');

  fireEvent.click(within(sources).getByTestId('test-row-a'));
  await waitFor(() =>
    expect(calls.testPullSource).toHaveBeenCalledWith({ source_config_id: 'a', max_samples: 8 }),
  );
  const sheet = await screen.findByTestId('cloud-pull-setup-sheet');
  expect(within(sheet).getByTestId('test-pull-result').textContent).toContain('64ms');
  fireEvent.click(within(sheet).getByRole('button', { name: 'Cancel' }));

  // Pause a pulling source undeploys + disables in one click.
  fireEvent.click(within(sources).getByTestId('toggle-row-a'));
  await waitFor(() => expect(calls.undeploySourceConfig).toHaveBeenCalledWith('a'));
  expect(calls.toggleSourceConfig).toHaveBeenCalledWith('a', false);

  // Start a paused source enables + deploys in one click.
  fireEvent.click(within(sources).getByTestId('toggle-row-b'));
  await waitFor(() => expect(calls.toggleSourceConfig).toHaveBeenCalledWith('b', true));
  expect(calls.deploySourceConfig).toHaveBeenCalledWith('b');
});

it('shows clickable provider cards when empty and pre-selects the chosen provider', async () => {
  calls.listSourceConfigs.mockResolvedValue([]);
  renderCloudPull();
  const gcpCard = await screen.findByTestId('empty-provider-gcp_pubsub');
  fireEvent.click(gcpCard);
  const sheet = await screen.findByTestId('cloud-pull-setup-sheet');
  expect(within(sheet).getByLabelText(/GCP Project ID/i)).toBeTruthy();
});

it('separates Ingest tokens and Cloud & connector secrets cleanly on Credentials with no Push listeners tab', async () => {
  renderCredentials();
  // Default sub-tab shows Ingest tokens only — no stacked vault or legacy Push listeners.
  expect(await screen.findByTestId('ingest-tokens-panel')).toBeTruthy();
  expect(screen.queryByTestId('credentials-manager')).toBeNull();
  expect(screen.queryByTestId('credentials-tab-listeners')).toBeNull();
  expect(screen.queryByTestId('push-listeners')).toBeNull();

  // Direct ?tab=secrets link (from Cloud pull / 3rd-Party Feeds "Saved credentials") opens the vault.
  cleanup();
  renderCredentials('/ingestion/log-sources/credentials?tab=secrets');
  const store = await screen.findByTestId('credentials-manager');
  expect(await within(store).findByText('AWS prod')).toBeTruthy();
  expect(within(store).getByText('Okta prod')).toBeTruthy();
  expect(screen.queryByTestId('ingest-tokens-panel')).toBeNull();
  expect(screen.queryByTestId('push-listeners')).toBeNull();
  fireEvent.click(within(store).getByRole('button', { name: /Add credential/ }));
  const addSheet = await screen.findByTestId('add-credential-sheet');
  expect(addSheet).toBeTruthy();
  // UI-014: sheet explains in-place Rotate rather than delete and re-add.
  expect(within(addSheet).getByText("You can't view this secret again after you save it. To replace it later, open the credential and choose Rotate.")).toBeTruthy();
  expect(within(addSheet).queryByText(/delete and re-add/i)).toBeNull();
});

it('opens a credential named by ?cred= on Credentials (the old /ingestion/credentials/:id link)', async () => {
  renderCredentials('/ingestion/log-sources/credentials?cred=cred_aws');
  const inspector = await screen.findByTestId('credential-inspector');
  await waitFor(() => expect(within(inspector).getAllByText('AWS prod').length).toBeGreaterThan(0));
  expect(within(inspector).getByTestId('credential-secret-masked').textContent).toContain('••••');
});

it('explains SQS at-least-once delays for both rotate and rollback on Credentials', async () => {
  renderCredentials('/ingestion/log-sources/credentials?cred=cred_aws');
  const inspector = await screen.findByTestId('credential-inspector');
  fireEvent.click(within(inspector).getByRole('button', { name: /^Rotate$/ }));
  expect(await screen.findByText(/visibility timeout \(300 seconds by default\)/)).toBeTruthy();
  expect(screen.getByText(/messages are delayed, not lost/)).toBeTruthy();

  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  const reopened = await screen.findByTestId('credential-inspector');
  fireEvent.click(within(reopened).getByRole('button', { name: 'Versions' }));
  expect(await within(reopened).findByText(/rotate or rollback can delay in-flight messages/)).toBeTruthy();
});

it('lands a credentials-only role on Credentials showing all its credentials, including Okta rotation', async () => {
  perms.granted = new Set(['credentials:view', 'credentials:rotate']);
  const has = (p: string) => perms.granted!.has(p);
  expect(ingestionHomeFor(has)).toBe('/ingestion/log-sources/credentials');
  calls.rotateCredential.mockResolvedValue({
    credential: { id: 'cred_okta', name: 'Okta prod', provider: 'okta', active_version: 2 },
    version: { version_number: 2 },
    redeploy: null,
  });
  renderCredentials();
  expect(screen.queryByRole('link', { name: '3rd-Party Feeds' })).toBeNull();
  const store = await screen.findByTestId('credentials-manager');
  expect(await within(store).findByText('AWS prod')).toBeTruthy();
  fireEvent.click(await within(store).findByText('Okta prod'));
  const inspector = await screen.findByTestId('credential-inspector');
  fireEvent.click(within(inspector).getByRole('button', { name: /^Rotate$/ }));
  const token = await screen.findByLabelText('API_TOKEN');
  fireEvent.change(token, { target: { value: 'okta-new-token' } });
  const submit = screen.getByRole('button', { name: /Rotate & activate v2/ });
  await waitFor(() => expect((submit as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(submit);
  await waitFor(() =>
    expect(calls.rotateCredential).toHaveBeenCalledWith(
      'cred_okta',
      expect.objectContaining({ credentials: { API_TOKEN: 'okta-new-token' } }),
    ),
  );
  expect(calls.listFeeds).not.toHaveBeenCalled();
});

it('gates Test and Start on credentials:use when a pull source references a stored credential', async () => {
  perms.granted = new Set([
    'source_configs:view',
    'source_configs:edit',
    'source_configs:deploy',
    // intentionally omit credentials:use
  ]);
  renderCloudPull();
  const sources = await screen.findByTestId('cloud-pull-sources');
  await within(sources).findByText('CloudTrail bucket');

  // Row a has credential_id='cred_aws': Test is hidden without credentials:use
  expect(within(sources).queryByTestId('test-row-a')).toBeNull();
  // Row b has no credential_id: Test remains available
  expect(within(sources).getByTestId('test-row-b')).toBeTruthy();
});

it('rolls back toggleSourceConfig(false) if deploySourceConfig fails during Start pulling', async () => {
  calls.deploySourceConfig.mockResolvedValueOnce({ success: false, message: 'Vector reload failed' });
  renderCloudPull();
  const sources = await screen.findByTestId('cloud-pull-sources');
  await within(sources).findByText('Audit topic');

  fireEvent.click(within(sources).getByTestId('toggle-row-b'));
  await waitFor(() => expect(calls.toggleSourceConfig).toHaveBeenCalledWith('b', true));
  await waitFor(() => expect(calls.deploySourceConfig).toHaveBeenCalledWith('b'));
  await waitFor(() => expect(calls.toggleSourceConfig).toHaveBeenCalledWith('b', false));
});
