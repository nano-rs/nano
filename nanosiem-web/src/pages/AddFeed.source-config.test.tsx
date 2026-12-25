// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
/**
 * NAN-6036: Add source → "Source configuration" with a library parser sent
 * `ingestion_method: 'routed'` for every configuration, so a Vector (or any
 * non-HTTP) configuration failed with "incompatible with parser
 * ingestion_method 'routed'". These cover the method sent per configuration,
 * the disabled configurations and their reasons, and the forward paths
 * (continue / skip) after a step fails, without going back.
 *
 * The API mock mirrors AddFeed.linear.test.tsx.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('@/lib/clipboard', () => ({ copyText: vi.fn().mockResolvedValue(true) }));

const mocks = vi.hoisted(() => ({
  createLogSource: vi.fn(), updateLogSource: vi.fn(), deployLogSource: vi.fn(), importParser: vi.fn(),
  getLogSource: vi.fn(), createToken: vi.fn(), getStatus: vi.fn(), listLogSources: vi.fn(), listStatus: vi.fn(),
  validateLogSourceVrl: vi.fn(), listSourceConfigs: vi.fn(), updateSourceConfig: vi.fn(), toggleSourceConfig: vi.fn(),
  deploySourceConfig: vi.fn(), createRoutingRule: vi.fn(), testPullSource: vi.fn(), createVectorMtlsCert: vi.fn(),
}));
const access = vi.hoisted(() => ({ melod: false, permissions: new Set<string>() }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ user: { id: 'u' }, hasPermission: (permission: string) => access.permissions.has(permission) }),
}));
const toastSpy = vi.hoisted(() => vi.fn());
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: toastSpy }), toast: toastSpy }));
vi.mock('@/hooks/use-capabilities', () => ({ useCapabilities: () => ({ capabilities: { melod: access.melod } }) }));
vi.mock('@/enterprise/hooks/use-melod-job', async (original) => ({
  ...(await original<typeof import('@/enterprise/hooks/use-melod-job')>()),
  useMelodJob: () => ({ start: vi.fn(), loading: false }),
}));
vi.mock('@/components/editor/VrlEditor', () => ({
  VrlEditor: ({ value, onChange }: { value: string; onChange: (v: string) => void }) => (
    <textarea aria-label="VRL" value={value} onChange={(e) => onChange(e.target.value)} />
  ),
}));
vi.mock('@/lib/api', () => ({
  ApiClientError: class extends Error {},
  api: {
    getSchemaFields: async () => ({ schema: 'ocsf', fields: [] }),
    getIngestEndpoint: async () => ({ base_url: 'http://siem.local', hostname: 'siem.local', scheme: 'http', hec_url: 'http://siem.local:8088',
      hec_event_url: 'http://siem.local:8088/services/collector/event', hec_health_url: '', nano_https_url: 'http://siem.local/ingest',
      otlp_logs_url: 'http://siem.local/otlp/v1/logs', otlp_traces_url: '', otlp_metrics_url: '', configured: true }),
    listLogSources: mocks.listLogSources,
    logSourceConnect: { listStatus: mocks.listStatus, getStatus: mocks.getStatus },
    listSourceConfigs: mocks.listSourceConfigs,
    updateSourceConfig: mocks.updateSourceConfig,
    toggleSourceConfig: mocks.toggleSourceConfig,
    deploySourceConfig: mocks.deploySourceConfig,
    testPullSource: mocks.testPullSource,
    createRoutingRule: mocks.createRoutingRule,
    checkRoutingRuleReachability: async () => ({ reachable: true, source_config_enabled: true, source_config_deployed: true }),
    listRoutingRules: async () => [],
    getLogSource: mocks.getLogSource,
    createLogSource: mocks.createLogSource,
    updateLogSource: mocks.updateLogSource,
    deployLogSource: mocks.deployLogSource,
    validateNamespace: async () => ({ valid: true }),
    validateLogSourceVrl: mocks.validateLogSourceVrl,
    testLogSourceVrl: async () => ({ success: true, output: {} }),
    search: async () => ({ results: [] }),
    getSourceTypes: async () => [],
    ingestTokens: { create: mocks.createToken },
    vectorMtls: { create: mocks.createVectorMtlsCert },
    parserRepositories: {
      importParser: mocks.importParser,
      listRepositories: async () => ({ repositories: [{ id: 'repo', name: 'nano-rs/parsers', enabled: true }] }),
      listParsers: async () => ['okta', 'unknown', 'otlp_log'].map((name) => ({ id: name, name, display_name: name === 'okta' ? 'Okta' : name,
        file_path: `${name}.yaml`, repository_id: 'repo', parser_vrl: '. = .', vendor: 'Okta', product: 'System log', category: 'identity' })),
    },
  },
}));

import { clearRecentIssuedTokens } from '@/lib/recent-issued-tokens';
import { AddFeed } from './AddFeed';

const CONFIGS = [
  { id: 'sc_http', name: 'HTTP Ingestion', config_type: 'http', enabled: true, deployed: true },
  { id: 'sc_otlp', name: 'OpenTelemetry (OTLP)', config_type: 'otlp', enabled: true, deployed: true },
  { id: 'sc_vector', name: 'Vector Ingestion', config_type: 'vector', enabled: true, deployed: true },
  { id: 'sc_kafka', name: 'Prod Kafka', config_type: 'kafka', enabled: true, deployed: true },
  { id: 'sc_s3', name: 'CloudTrail bucket', config_type: 'aws_s3', enabled: true, deployed: false },
];


function LocationProbe() {
  const location = useLocation();
  return <span data-testid="location">{`${location.pathname}${location.search}`}</span>;
}
function renderAddFeed(entry = '/ingestion/log-sources/new') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[entry]}>
        <AddFeed />
        <LocationProbe />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  access.melod = false;
  access.permissions = new Set(['settings:system', 'melod:parser', 'source_configs:view', 'source_configs:edit', 'source_configs:deploy', 'credentials:use']);
  mocks.listSourceConfigs.mockReset().mockResolvedValue(CONFIGS);
  mocks.updateSourceConfig.mockReset().mockImplementation(async (id: string, req: Record<string, unknown>) => ({
    ...(CONFIGS.find((c) => c.id === id) ?? { id, name: id, config_type: 'gcp_pubsub', enabled: true, deployed: true }),
    ...req,
  }));
  mocks.toggleSourceConfig.mockReset().mockImplementation(async (id: string, enabled: boolean) => ({
    ...(CONFIGS.find((c) => c.id === id) ?? { id, name: id, config_type: 'gcp_pubsub', deployed: true }),
    enabled,
  }));
  mocks.deploySourceConfig.mockReset().mockResolvedValue({ success: true });
  mocks.testPullSource.mockReset().mockResolvedValue({ ok: true, provider: 'gcp_pubsub', summary: 'ok', samples: [], latency_ms: 40 });
  mocks.createRoutingRule.mockReset().mockResolvedValue({ id: 'rule' });
  Element.prototype.scrollIntoView ??= () => {};
  globalThis.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} } as unknown as typeof ResizeObserver;
  mocks.listLogSources.mockReset().mockResolvedValue([
    { id: 'lsrc_pa', name: 'Palo Alto traffic', match_values: ['palo_alto_traffic'], deployed: true, enabled: true, lifecycle_status: 'active', source_type: 'routed' },
  ]);
  mocks.listStatus.mockReset().mockResolvedValue([
    { source_id: 'lsrc_pa', route_key: 'palo_alto_traffic', state: 'receiving', deployed: true, lifecycle_status: 'active', push_capable: true, events_24h: 9, active_tokens: 1 },
  ]);
  mocks.getStatus.mockReset().mockResolvedValue({ source_id: 'lsrc_new', route_key: 'vercel', state: 'awaiting_data', deployed: false,
    lifecycle_status: 'draft', push_capable: true, events_24h: 0, active_tokens: 0, tokens: [] });
  mocks.createLogSource.mockReset().mockResolvedValue({ id: 'lsrc_new' });
  mocks.updateLogSource.mockReset().mockResolvedValue({ id: 'lsrc_new' });
  mocks.deployLogSource.mockReset().mockResolvedValue({ success: true });
  mocks.importParser.mockReset().mockResolvedValue({ log_source_id: 'lsrc_okta', import_type: 'linked' });
  mocks.createToken.mockReset().mockResolvedValue({ token: 'nit_TOKENVALUE', credential: { credential_id: 'cred-1', name: 'vercel-hec',
    token_prefix: 'nit_TOKENVA', state: 'active', route_key: 'vercel', created_at: '', revocable: true } });
  mocks.getLogSource.mockReset();
  mocks.validateLogSourceVrl.mockReset().mockResolvedValue({ valid: true, errors: [], diagnostics: [] });
  clearRecentIssuedTokens();
  localStorage.removeItem('add-feed-side-pane-collapsed');
});
afterEach(() => {
  clearRecentIssuedTokens();
  cleanup();
});

async function reachTransport(catalogName?: string, mode: 'kafka' | 'aws_s3' | 'listener' | 'raw' = 'listener') {
  renderAddFeed();
  if (catalogName) {
    const catalog = await screen.findByTestId('source-catalog');
    await waitFor(() => expect(within(catalog).getByText(catalogName)).toBeTruthy());
    fireEvent.click(within(catalog).getByText(catalogName));
  } else {
    fireEvent.click(screen.getByTestId('choose-custom-source'));
    fireEvent.change(screen.getByLabelText('Source name'), { target: { value: 'Vercel' } });
  }
  fireEvent.click(screen.getByTestId('source-continue'));
  fireEvent.click(await screen.findByTestId('details-continue'));
  await screen.findByTestId('transport-pull');
  if (mode === 'kafka') {
    fireEvent.click(await screen.findByTestId('transport-pull-kafka'));
    await screen.findByTestId('source-config-sc_kafka');
  } else if (mode === 'aws_s3') {
    fireEvent.click(await screen.findByTestId('transport-pull-aws_s3'));
    await screen.findByTestId('source-config-sc_s3');
  } else if (mode === 'listener') {
    fireEvent.click(await screen.findByTestId('toggle-listener-configs'));
    await screen.findByTestId('source-config-sc_vector');
  }
}

const card = (id: string) => screen.getByTestId(`source-config-${id}`) as HTMLButtonElement;

it('the reported bug: a library parser on the Vector configuration imports with ingestion_method vector', async () => {
  await reachTransport('Okta');
  fireEvent.click(card('sc_vector'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.importParser).toHaveBeenCalledWith('repo', 'okta.yaml', expect.objectContaining({
    import_type: 'linked', source_type: 'okta', ingestion_method: 'vector', dispatch_source_config_id: 'sc_vector',
  })));
  await waitFor(() => expect(mocks.deployLogSource).toHaveBeenCalledWith('lsrc_okta', { ocsf: { unattestedSystemInstall: true } }));
  expect(await screen.findByText('Review & publish')).toBeTruthy();
  expect(screen.queryByTestId('transport-error')).toBeNull();
  // neon P1-2: the wizard never deploys a source configuration at Transport
  // (Vector has no route of its own; deploying it can evict HTTP's route).
  expect(mocks.deploySourceConfig).not.toHaveBeenCalled();
  // Vector events reach the router directly: no config deploy is needed.
  expect(screen.queryByTestId('config-deploy-needed')).toBeNull();
});

it.each([
  ['sc_http', 'routed', 'listener' as const],
  ['sc_kafka', 'kafka', 'kafka' as const],
])('a library parser on %s imports with %s', async (configId, method, mode) => {
  await reachTransport('Okta', mode);
  fireEvent.click(card(configId));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.importParser).toHaveBeenCalledWith('repo', 'okta.yaml', expect.objectContaining({
    ingestion_method: method, dispatch_source_config_id: configId,
  })));
});

it('a library parser cannot pick a pull configuration that is not running, and says why', async () => {
  await reachTransport('Okta', 'aws_s3');
  expect(card('sc_s3').disabled).toBe(true);
  expect(screen.getByTestId('source-config-sc_s3-reason').textContent).toMatch(/not running yet/);
  fireEvent.click(card('sc_s3'));
  expect((screen.getByTestId('transport-continue') as HTMLButtonElement).disabled).toBe(true);
  expect(mocks.importParser).not.toHaveBeenCalled();
  // Deployed pull and always-on listeners stay usable.
  fireEvent.click(screen.getByTestId('transport-pull-kafka'));
  expect((await screen.findByTestId('source-config-sc_kafka') as HTMLButtonElement).disabled).toBe(false);
  fireEvent.click(screen.getByTestId('toggle-listener-configs'));
  expect((await screen.findByTestId('source-config-sc_vector') as HTMLButtonElement).disabled).toBe(false);
});

it('without source_configs:edit every configuration is disabled with a plain reason, and push still works', async () => {
  access.permissions = new Set(['settings:system', 'melod:parser', 'source_configs:view']);
  await reachTransport('Okta', 'listener');
  for (const id of ['sc_http', 'sc_otlp', 'sc_vector']) {
    expect(card(id).disabled).toBe(true);
    expect(screen.getByTestId(`source-config-${id}-reason`).textContent).toMatch(/permission to edit source configurations/);
  }
  fireEvent.click(screen.getByTestId('transport-pull-kafka'));
  expect((await screen.findByTestId('source-config-sc_kafka') as HTMLButtonElement).disabled).toBe(true);
  expect(screen.getByTestId('source-config-sc_kafka-reason').textContent).toMatch(/permission to edit source configurations/);
  fireEvent.click(within(screen.getByTestId('transport-hec')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.importParser).toHaveBeenCalledWith('repo', 'okta.yaml', expect.objectContaining({ ingestion_method: 'routed', dispatch_source_config_id: undefined })));
});

it('a custom source on a source configuration is still saved as routed, bound to that configuration', async () => {
  await reachTransport(undefined, 'aws_s3');
  // Custom sources may use an undeployed configuration: Review warns about it.
  expect(card('sc_s3').disabled).toBe(false);
  fireEvent.click(screen.getByTestId('toggle-listener-configs'));
  fireEvent.click(await screen.findByTestId('source-config-sc_vector'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.createLogSource).toHaveBeenCalledWith(expect.objectContaining({
    source_type: 'routed', dispatch_source_config_id: 'sc_vector', lifecycle_status: 'draft',
  })));
  expect(mocks.importParser).not.toHaveBeenCalled();
});

it('a failed import keeps the user on Transport with the choice kept, and Continue works after a retry', async () => {
  mocks.importParser.mockRejectedValueOnce(new Error('Bad request: something went wrong'));
  await reachTransport('Okta');
  fireEvent.click(card('sc_vector'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  const error = await screen.findByTestId('transport-error');
  expect(error.textContent).toContain('something went wrong');
  // No source exists yet: say why the step is required, no skip.
  expect(error.textContent).toMatch(/has to be created before you can go on/);
  expect(screen.queryByTestId('transport-skip')).toBeNull();
  // Choices kept: still on Source configuration with Vector selected.
  expect(card('sc_vector').className).toContain('border-primary');
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.importParser).toHaveBeenCalledTimes(2));
  expect(await screen.findByText('Review & publish')).toBeTruthy();
  await waitFor(() => expect(screen.queryByTestId('transport-error')).toBeNull());
});

it('when the source was created but going live failed, the user can continue without going back', async () => {
  mocks.deployLogSource.mockResolvedValueOnce({ success: false, message: 'Vector reload failed' });
  await reachTransport('Okta', 'kafka');
  fireEvent.click(card('sc_kafka'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  const error = await screen.findByTestId('transport-error');
  expect(error.textContent).toContain('Vector reload failed');
  fireEvent.click(screen.getByTestId('transport-skip'));
  expect(await screen.findByText('Review & publish')).toBeTruthy();
  expect(screen.queryByTestId('transport-error')).toBeNull();
  // Not imported twice.
  expect(mocks.importParser).toHaveBeenCalledTimes(1);
});

it('Connect offers Skip for now when no token was issued, and finishes to the list', async () => {
  await reachTransport('Okta');
  fireEvent.click(within(screen.getByTestId('transport-hec')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  const finish = (await screen.findByTestId('connect-finish')) as HTMLButtonElement;
  expect(finish.disabled).toBe(true);
  fireEvent.click(screen.getByTestId('connect-skip'));
  await waitFor(() => expect(screen.getByTestId('location').textContent).toMatch(/^\/ingestion\/log-sources\?highlight=lsrc_okta/));
});

it('Connect hides Skip once a token was issued (it is shown once) and says how to finish', async () => {
  await reachTransport('Okta');
  fireEvent.click(within(screen.getByTestId('transport-hec')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  fireEvent.click(await screen.findByRole('button', { name: /Issue token/ }));
  await waitFor(() => expect(mocks.createToken).toHaveBeenCalled());
  await waitFor(() => expect(screen.queryByTestId('connect-skip')).toBeNull());
  expect(screen.getByTestId('connect-finish-hint').textContent).toMatch(/shown only once/);
});

it('parser errors do not trap the user on Parse: Continue anyway goes to Review', async () => {
  renderAddFeed();
  fireEvent.click(screen.getByTestId('choose-custom-source'));
  fireEvent.change(screen.getByLabelText('Source name'), { target: { value: 'Vercel' } });
  fireEvent.click(screen.getByTestId('source-continue'));
  fireEvent.click(await screen.findByTestId('details-continue'));
  fireEvent.click(within(await screen.findByTestId('transport-hec')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.createLogSource).toHaveBeenCalled());
  fireEvent.click(await screen.findByTestId('connect-continue'));
  await screen.findByTestId('parse-panes');
  mocks.validateLogSourceVrl.mockResolvedValue({
    valid: false,
    errors: ['error[E103]: unhandled fallible assignment'],
    diagnostics: [{ severity: 'error', message: 'error[E103]: unhandled fallible assignment' }],
  });
  fireEvent.change(screen.getByLabelText('VRL'), { target: { value: '.a = upcase(.b)' } });
  fireEvent.click(screen.getByRole('button', { name: 'Validate' }));
  expect(await screen.findByTestId('parse-continue-hint')).toBeTruthy();
  const next = screen.getByTestId('parse-continue') as HTMLButtonElement;
  expect(next.disabled).toBe(false);
  expect(next.textContent).toContain('Continue anyway');
  fireEvent.click(next);
  expect(await screen.findByText('Review & publish')).toBeTruthy();
});

it('a resumed source keeps its stored ingestion method when saved again', async () => {
  mocks.getLogSource.mockResolvedValue({ id: 'lsrc_k', name: 'Okta', match_values: ['okta'], namespace: 'default', parser_vrl: '. = .',
    source_type: 'kafka', dispatch_source_config_id: 'sc_kafka', timezone: 'UTC' });
  renderAddFeed('/ingestion/log-sources/new?source_id=lsrc_k&stage=transport');
  await waitFor(() => expect(mocks.getLogSource).toHaveBeenCalledWith('lsrc_k'));
  await screen.findByTestId('source-config-sc_kafka', undefined, { timeout: 3000 });
  await waitFor(() => expect(card('sc_kafka').className).toContain('border-primary'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.updateLogSource).toHaveBeenCalledWith('lsrc_k', expect.objectContaining({
    source_type: 'kafka', dispatch_source_config_id: 'sc_kafka',
  })));
});

it('neon P1-1: a library parser cannot pick the OpenTelemetry configuration, and says why', async () => {
  await reachTransport('Okta');
  expect(card('sc_otlp').disabled).toBe(true);
  expect(screen.getByTestId('source-config-sc_otlp-reason').textContent).toMatch(/Pick OTLP above instead/);
});

it('neon P1-2: a library pull source tells the user its configuration needs a deploy, and links to it, without deploying it', async () => {
  await reachTransport('Okta', 'kafka');
  fireEvent.click(card('sc_kafka'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  const note = await screen.findByTestId('config-deploy-needed');
  expect(note.textContent).toContain('Prod Kafka');
  expect(within(note).getByRole('link').getAttribute('href')).toBe('/ingestion/source-configurations/sc_kafka');
  expect(mocks.deploySourceConfig).not.toHaveBeenCalled();
});

it('neon P1-4: without source_configs:deploy, live configurations are disabled; without credentials:use a custom source cannot use a credential-backed one', async () => {
  access.permissions = new Set(['settings:system', 'melod:parser', 'source_configs:view', 'source_configs:edit', 'credentials:use']);
  await reachTransport('Okta', 'kafka');
  expect(card('sc_kafka').disabled).toBe(true);
  expect(screen.getByTestId('source-config-sc_kafka-reason').textContent).toMatch(/permission to deploy source configurations/);
  cleanup();
  access.permissions = new Set(['settings:system', 'melod:parser', 'source_configs:view', 'source_configs:edit', 'source_configs:deploy']);
  mocks.listSourceConfigs.mockResolvedValue([...CONFIGS, { id: 'sc_cred', name: 'Creds Kafka', config_type: 'kafka', enabled: true, deployed: true, credential_id: 'cred_1' }]);
  await reachTransport(undefined, 'kafka');
  expect(card('sc_cred').disabled).toBe(true);
  expect(screen.getByTestId('source-config-sc_cred-reason').textContent).toMatch(/permission to use credentials/);
  expect(card('sc_kafka').disabled).toBe(false);
});

it('neon P1-3: once a library source is imported the Transport choice is locked, so a retry cannot rebind it', async () => {
  mocks.deployLogSource.mockResolvedValueOnce({ success: false, message: 'Vector reload failed' });
  await reachTransport('Okta', 'kafka');
  fireEvent.click(card('sc_kafka'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await screen.findByTestId('transport-error');
  expect(screen.getByTestId('transport-locked')).toBeTruthy();
  // Other pull providers and push options cannot be picked now.
  expect((screen.getByTestId('transport-pull-aws_s3') as HTMLButtonElement).disabled).toBe(true);
  fireEvent.click(within(screen.getByTestId('transport-hec')).getByRole('radio'));
  expect(card('sc_kafka').className).toContain('border-primary');
  // Retrying goes live again on the same binding; it does not re-import.
  fireEvent.click(screen.getByTestId('transport-continue'));
  expect(await screen.findByText('Review & publish')).toBeTruthy();
  expect(mocks.importParser).toHaveBeenCalledTimes(1);
  expect(mocks.deployLogSource).toHaveBeenCalledTimes(2);
  // The retry saves the source as it is: same method, same configuration.
  expect(mocks.updateLogSource).toHaveBeenCalledWith('lsrc_okta', expect.objectContaining({ source_type: 'kafka', dispatch_source_config_id: 'sc_kafka' }));
});

it('Cloud pull cards separate pull providers from push listeners and show setup guidance when empty', async () => {
  await reachTransport(undefined, 'raw');
  // Push listeners are NOT dumped under Cloud & queue pull by default.
  expect(screen.queryByTestId('source-config-sc_http')).toBeNull();
  expect(screen.queryByTestId('source-config-sc_vector')).toBeNull();
  // All 6 side-by-side pull provider cards are rendered.
  for (const p of ['aws_s3', 'gcp_pubsub', 'azure_event_hubs', 'kafka', 'aws_sqs', 'crowdstrike_fdr']) {
    expect(screen.getByTestId(`transport-pull-${p}`)).toBeTruthy();
  }
  // Picking an unconfigured provider shows the Cloud pull setup prompt instead of HTTP/Vector listeners.
  fireEvent.click(screen.getByTestId('transport-pull-gcp_pubsub'));
  const empty = await screen.findByTestId('pull-empty-state');
  expect(empty.textContent).toContain('No GCP Pub/Sub pull sources configured yet');
  expect(screen.queryByTestId('source-config-sc_vector')).toBeNull();

  // Picking a provider with a configured pull source frames it inside pull-provider-panel
  // and keeps ONLY the concrete pull source highlighted with border-primary (not both cards).
  fireEvent.click(screen.getByTestId('transport-pull-kafka'));
  const panel = await screen.findByTestId('pull-provider-panel');
  expect(within(panel).getByTestId('source-config-sc_kafka').className).toContain('border-primary');
  expect(screen.getByTestId('transport-pull-kafka').className).not.toContain('border-primary');
});

it('scales cleanly to 25+ pull sources per provider with a searchable dropdown picker', async () => {
  const manyPubSub = Array.from({ length: 25 }, (_, i) => ({
    id: `sc_gcp_${i + 1}`,
    name: `gcp-audit-${String(i + 1).padStart(2, '0')}`,
    config_type: 'gcp_pubsub',
    enabled: true,
    deployed: true,
    connection_config: {
      project: `proj-${i + 1}`,
      subscription: `audit-sub-${String(i + 1).padStart(2, '0')}`,
    },
  }));
  mocks.listSourceConfigs.mockResolvedValue([...CONFIGS, ...manyPubSub]);
  await reachTransport(undefined, 'raw');

  expect(screen.getByTestId('transport-pull-gcp_pubsub').textContent).toContain('25 ready');
  fireEvent.click(screen.getByTestId('transport-pull-gcp_pubsub'));

  const menu = await screen.findByTestId('pull-source-dropdown-menu');
  const search = within(menu).getByTestId('pull-source-search');
  fireEvent.change(search, { target: { value: 'audit-sub-19' } });

  expect(within(menu).getByTestId('source-config-sc_gcp_19')).toBeTruthy();
  expect(within(menu).queryByTestId('source-config-sc_gcp_1')).toBeNull();

  // Selecting closes the searchable menu into the compact 1-line selected bar.
  fireEvent.click(within(menu).getByTestId('source-config-sc_gcp_19'));
  expect(screen.queryByTestId('pull-source-dropdown-menu')).toBeNull();
  expect(screen.getByTestId('source-config-sc_gcp_19').textContent).toContain('proj-19 / audit-sub-19');
});

it('Vector native Connect shows the scripts/nano vector-client-cert guide, interactive generator, and Skip live wait label', async () => {
  access.permissions.add('settings:system');
  try {
    mocks.createVectorMtlsCert.mockResolvedValueOnce({
      cert: {
        id: 'cert_1',
        name: 'vercel',
        description: '',
        source_slug: 'vercel',
        leaf_cert_pem: '-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n',
        serial_hex: 'AABBCCDD11223344',
        fingerprint_sha256: 'deadbeef'.repeat(8),
        mode: 'generated',
        status: 'active',
        not_before: '2026-12-02T00:00:00Z',
        expires_at: '2027-12-02T00:00:00Z',
        days_remaining: 365,
        expired: false,
        expiring_soon: false,
        renewed_count: 0,
        last_renewed_at: null,
        revoked_at: null,
        created_by_user_id: 'u',
        created_at: '2026-12-02T00:00:00Z',
        updated_at: '2026-12-02T00:00:00Z',
      },
      server_ca_pem: '-----BEGIN CERTIFICATE-----\nSRVCA\n-----END CERTIFICATE-----\n',
      client_cert_pem: '-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n',
      client_key_pem: '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n',
      sender_ca_cert_pem: '-----BEGIN CERTIFICATE-----\nSNDCA\n-----END CERTIFICATE-----\n',
      vector_toml: '[sinks.nano_vector]\naddress = "siem.local:6000"\ntls.crt_file = "/etc/nano/vercel.crt"\n',
      sync: { active_certs: 1, total_nodes: 1, synced_nodes: 1, disabled_nodes: 0, failed_nodes: 0, errors: [] },
    });
    await reachTransport(undefined, 'raw');
    fireEvent.click(within(screen.getByTestId('transport-vector_native')).getByRole('radio'));
    fireEvent.click(screen.getByTestId('transport-continue'));
    const guide = await screen.findByTestId('vector-mtls-cert-guide');
    expect(guide.textContent).toContain('./scripts/nano vector-client-cert');
    expect(screen.getByTestId('connect-continue').textContent).toContain('Skip live wait');

    fireEvent.click(screen.getByTestId('addfeed-vector-mtls-generate'));
    await waitFor(() => expect(mocks.createVectorMtlsCert).toHaveBeenCalledWith(
      expect.objectContaining({ name: 'vercel', validity_days: 365 }),
    ));
    const bundle = await screen.findByTestId('vector-mtls-issued-bundle');
    expect(bundle.textContent).toContain('Private key is shown once and never stored by nano');
    expect(screen.getByTestId('vector-mtls-download-ca')).toBeTruthy();
    expect(screen.getByTestId('vector-mtls-download-crt')).toBeTruthy();
    expect(screen.getByTestId('vector-mtls-download-key')).toBeTruthy();
  } finally {
    access.permissions.delete('settings:system');
  }
});

it('Syslog Connect shows the private-networks-only exposure security warning above forwarder snippets', async () => {
  await reachTransport(undefined, 'raw');
  fireEvent.click(within(screen.getByTestId('transport-syslog')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  const warning = await screen.findByTestId('syslog-security-warning');
  expect(warning.textContent).toContain('Private networks only — do not expose Syslog to the internet');
  expect(warning.textContent).toContain('NANO_OCSF_SYSLOG_ALLOW_CIDRS');
});

it('neon P1-3: a resumed pull source is locked to its transport; a custom routed draft still can switch', async () => {
  mocks.getLogSource.mockResolvedValue({ id: 'lsrc_k', name: 'Okta', match_values: ['okta'], namespace: 'default', parser_vrl: '. = .',
    source_type: 'kafka', dispatch_source_config_id: 'sc_kafka', timezone: 'UTC' });
  renderAddFeed('/ingestion/log-sources/new?source_id=lsrc_k&stage=transport');
  await screen.findByTestId('source-config-sc_kafka', undefined, { timeout: 3000 });
  expect(screen.getByTestId('transport-locked')).toBeTruthy();
  fireEvent.click(within(screen.getByTestId('transport-hec')).getByRole('radio'));
  expect(screen.getByTestId('source-config-sc_kafka')).toBeTruthy(); // still on Source configuration
  cleanup();
  mocks.getLogSource.mockResolvedValue({ id: 'lsrc_c', name: 'Vercel', match_values: ['vercel'], namespace: 'default', parser_vrl: '',
    source_type: 'routed', dispatch_source_config_id: null, timezone: 'UTC' });
  renderAddFeed('/ingestion/log-sources/new?source_id=lsrc_c&stage=transport');
  await screen.findByTestId('transport-pull', undefined, { timeout: 3000 });
  expect(screen.queryByTestId('transport-locked')).toBeNull();
});

it('custom Cloud Pull routes straight into Step 4 Pull & auto-parse and binds default_source_type when unclaimed', async () => {
  const gcpPull = {
    id: 'sc_gcp_live',
    name: 'asdsdasdsd',
    config_type: 'gcp_pubsub',
    enabled: true,
    deployed: true,
    default_source_type: 'asdsdasdsd',
    connection_config: { project: 'nano-byoc-test', subscription: 'nano-pull-test-sub' },
  };
  mocks.listSourceConfigs.mockResolvedValue([...CONFIGS, gcpPull]);
  mocks.updateSourceConfig.mockResolvedValueOnce({ ...gcpPull, default_source_type: 'vercel' });
  await reachTransport(undefined, 'raw');

  fireEvent.click(screen.getByTestId('transport-pull-gcp_pubsub'));
  await screen.findByTestId('source-config-sc_gcp_live');
  const continueBtn = screen.getByTestId('transport-continue');
  expect(continueBtn.textContent).toContain('Continue to pull & auto-parse');

  fireEvent.click(continueBtn);

  await waitFor(() =>
    expect(mocks.createLogSource).toHaveBeenCalledWith(
      expect.objectContaining({
        source_type: 'routed',
        dispatch_source_config_id: 'sc_gcp_live',
        lifecycle_status: 'draft',
      }),
    ),
  );
  // Standalone placeholder default ('asdsdasdsd', owned by no log source) is rebound automatically.
  await waitFor(() =>
    expect(mocks.updateSourceConfig).toHaveBeenCalledWith('sc_gcp_live', { default_source_type: 'vercel' }),
  );
  // Lands on Step 4 Pull & auto-parse (FirstEventPanel + Peek & auto-parse), NOT legacy empty Step 5.
  const banner = await screen.findByTestId('cloud-pull-connect-banner');
  expect(banner.textContent).toContain('asdsdasdsd');
  expect(banner.textContent).toContain('Pulling live');
  expect(banner.textContent).toContain('nano-byoc-test / nano-pull-test-sub');
  expect(screen.getByTestId('first-event-panel')).toBeTruthy();
  expect(screen.getByTestId('first-event-peek-forge')).toBeTruthy();
  expect(screen.queryByTestId('parse-panes')).toBeNull();
});

it('protects an active pull target owned by another log source and offers 1-click rebind in Step 4', async () => {
  const sharedPull = {
    id: 'sc_gcp_shared',
    name: 'shared-pubsub',
    config_type: 'gcp_pubsub',
    enabled: true,
    deployed: true,
    default_source_type: 'palo_alto_traffic',
    connection_config: { project: 'nano-byoc-test', subscription: 'shared-sub' },
  };
  mocks.listSourceConfigs.mockResolvedValue([...CONFIGS, sharedPull]);
  mocks.updateSourceConfig.mockResolvedValueOnce({ ...sharedPull, default_source_type: 'vercel' });
  await reachTransport(undefined, 'raw');

  fireEvent.click(screen.getByTestId('transport-pull-gcp_pubsub'));
  await screen.findByTestId('source-config-sc_gcp_shared');
  fireEvent.click(screen.getByTestId('transport-continue'));

  const mismatch = await screen.findByTestId('cloud-pull-target-mismatch');
  expect(mismatch.textContent).toContain('palo_alto_traffic');
  expect(mocks.updateSourceConfig).not.toHaveBeenCalled();

  fireEvent.click(screen.getByTestId('cloud-pull-rebind-default'));
  await waitFor(() =>
    expect(mocks.updateSourceConfig).toHaveBeenCalledWith('sc_gcp_shared', { default_source_type: 'vercel' }),
  );
});

it('neon P2-2: Skip for now and Cancel wait while a token is being created', async () => {
  let release: (v: unknown) => void = () => {};
  mocks.createToken.mockReturnValueOnce(new Promise((r) => { release = r; }));
  await reachTransport('Okta');
  fireEvent.click(within(screen.getByTestId('transport-hec')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  expect(await screen.findByTestId('connect-skip')).toBeTruthy();
  fireEvent.click(await screen.findByRole('button', { name: /Issue token/ }));
  await waitFor(() => expect(mocks.createToken).toHaveBeenCalled());
  await waitFor(() => expect(screen.queryByTestId('connect-skip')).toBeNull());
  expect((screen.getByTestId('add-feed-cancel') as HTMLButtonElement).disabled).toBe(true);
  release({ token: 'nit_TOKENVALUE', credential: { credential_id: 'cred-1', name: 'okta-hec', token_prefix: 'nit_TOKENVA', state: 'active',
    route_key: 'okta', created_at: '', revocable: true } });
  await waitFor(() => expect((screen.getByTestId('add-feed-cancel') as HTMLButtonElement).disabled).toBe(false));
});

it('does not call listSourceConfigs when caller lacks source_configs:view', async () => {
  access.permissions = new Set(['settings:system', 'melod:parser']);
  renderAddFeed();
  await screen.findByTestId('add-feed-linear');
  expect(mocks.listSourceConfigs).not.toHaveBeenCalled();
});

it('surfaces Cloud Pull wiring error via toast instead of swallowing it', async () => {
  const unclaimedPull = {
    id: 'sc_gcp_err',
    name: 'PubSub Err',
    config_type: 'gcp_pubsub',
    enabled: false,
    deployed: false,
    default_source_type: null,
  };
  mocks.listSourceConfigs.mockResolvedValue([...CONFIGS, unclaimedPull]);
  mocks.updateSourceConfig.mockRejectedValueOnce(new Error('config locked by admin'));

  await reachTransport(undefined, 'raw');
  fireEvent.click(screen.getByTestId('transport-pull-gcp_pubsub'));
  await screen.findByTestId('source-config-sc_gcp_err');
  fireEvent.click(screen.getByTestId('transport-continue'));

  await waitFor(() =>
    expect(toastSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        title: expect.stringMatching(/Cloud pull wiring/i),
        description: expect.stringContaining('config locked by admin'),
        variant: 'destructive',
      }),
    ),
  );
});
