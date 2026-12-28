// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
/**
 * NAN-4922 (main's AddFeed.shared tests, re-backed on the ClickHouse product):
 * "Add source" is one linear flow. Source → Details → Transport → Connect →
 * Parse → Review. A custom source is created as a draft at Transport →
 * Continue and receives a token at once; a repository source is imported
 * linked and deployed, so Connect can finish without parsing; an existing
 * source in the catalog opens its detail page to add a credential; and
 * `?source=` resumes an existing source on Connect.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('@/lib/clipboard', () => ({ copyText: vi.fn().mockResolvedValue(true) }));

const mocks = vi.hoisted(() => ({
  createLogSource: vi.fn(), updateLogSource: vi.fn(), deployLogSource: vi.fn(), publishLogSource: vi.fn(), importParser: vi.fn(),
  getLogSource: vi.fn(), createToken: vi.fn(), getStatus: vi.fn(), listLogSources: vi.fn(), listStatus: vi.fn(),
  validateLogSourceVrl: vi.fn(), forgeSamples: vi.fn(), forgeSynth: vi.fn(),
}));
const access = vi.hoisted(() => ({ melod: false, permissions: new Set<string>() }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ user: { id: 'u' }, hasPermission: (permission: string) => access.permissions.has(permission) }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }), toast: vi.fn() }));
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
    listSourceConfigs: async () => [],
    listRoutingRules: async () => [],
    getLogSource: mocks.getLogSource,
    createLogSource: mocks.createLogSource,
    updateLogSource: mocks.updateLogSource,
    deployLogSource: mocks.deployLogSource,
    publishLogSource: mocks.publishLogSource,
    validateNamespace: async () => ({ valid: true }),
    validateLogSourceVrl: mocks.validateLogSourceVrl,
    testLogSourceVrl: async () => ({ success: true, output: {} }),
    search: async () => ({ results: [] }),
    getSourceTypes: async () => [],
    ingestTokens: { create: mocks.createToken },
    parsersForge: { samples: mocks.forgeSamples, synth: mocks.forgeSynth },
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
  access.permissions = new Set(['settings:system', 'melod:parser', 'search:execute', 'parsers:view']);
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
  mocks.publishLogSource.mockReset().mockResolvedValue({ success: true });
  mocks.importParser.mockReset().mockResolvedValue({ log_source_id: 'lsrc_okta', import_type: 'linked' });
  mocks.createToken.mockReset().mockResolvedValue({ token: 'nit_TOKENVALUE', credential: { credential_id: 'cred-1', name: 'vercel-hec',
    token_prefix: 'nit_TOKENVA', state: 'active', route_key: 'vercel', created_at: '', revocable: true } });
  mocks.getLogSource.mockReset();
  mocks.validateLogSourceVrl.mockReset().mockResolvedValue({ valid: true, errors: [], diagnostics: [] });
  mocks.forgeSamples.mockReset();
  mocks.forgeSynth.mockReset();
  clearRecentIssuedTokens();
  localStorage.removeItem('add-feed-side-pane-collapsed');
});
afterEach(() => {
  clearRecentIssuedTokens();
  cleanup();
});

async function reachCustomParser() {
  renderAddFeed();
  fireEvent.click(screen.getByTestId('choose-custom-source'));
  fireEvent.change(screen.getByLabelText('Source name'), { target: { value: 'Vercel' } });
  fireEvent.click(screen.getByTestId('source-continue'));
  await screen.findByTestId('feed-identifier');
  fireEvent.click(screen.getByTestId('details-continue'));
  fireEvent.click(within(await screen.findByTestId('transport-hec')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.createLogSource).toHaveBeenCalled());
  fireEvent.click(await screen.findByRole('button', { name: /Issue token/ }));
  await waitFor(() => expect(mocks.createToken).toHaveBeenCalled());
  fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));
  fireEvent.click(screen.getByTestId('connect-continue'));
  expect(await screen.findByTestId('parse-panes')).toBeTruthy();
}

it('walks a custom source Source → Details → Transport → Connect and binds the token to the new draft', async () => {
  renderAddFeed();
  expect(screen.getByTestId('add-feed-linear')).toBeTruthy();
  fireEvent.click(screen.getByTestId('choose-custom-source'));
  expect(screen.queryByTestId('source-catalog')).toBeNull();
  expect(screen.getByTestId('custom-source-panel')).toBeTruthy();
  // Small back button returns to the catalog if the user changes their mind
  fireEvent.click(screen.getByTestId('custom-source-back'));
  expect(screen.getByTestId('source-catalog')).toBeTruthy();
  fireEvent.click(screen.getByTestId('choose-custom-source'));
  fireEvent.change(screen.getByLabelText('Source name'), { target: { value: 'Vercel' } });
  fireEvent.click(screen.getByTestId('source-continue'));
  const identifier = await screen.findByTestId('feed-identifier');
  expect((identifier as HTMLInputElement).value).toBe('vercel');
  // OCSF: the identifier is shown as the field Search scopes by.
  await waitFor(() => expect(screen.getByTestId('source-details').textContent).toContain('metadata.log_source ='));
  fireEvent.click(screen.getByTestId('details-continue'));
  fireEvent.click(within(await screen.findByTestId('transport-hec')).getByRole('radio'));
  // No draft from a half-typed name: it is created at Transport → Continue.
  expect(mocks.createLogSource).not.toHaveBeenCalled();
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.createLogSource).toHaveBeenCalledWith(expect.objectContaining({ lifecycle_status: 'draft', match_values: ['vercel'], source_type: 'routed' })));
  fireEvent.click(await screen.findByRole('button', { name: /Issue token/ }));
  await waitFor(() => expect(mocks.createToken).toHaveBeenCalledWith('vercel-hec', 'lsrc_new'));
  expect(await screen.findByTestId('sender-snippet-body')).toBeTruthy();
  expect(screen.getByTestId('sender-snippet-body').textContent).toContain('http://siem.local:8088/services/collector/event');
  // Resumable address on Connect.
  await waitFor(() => expect(screen.getByTestId('location').textContent).toContain('source_id=lsrc_new'));
  expect(screen.getByTestId('location').textContent).toContain('stage=connect');
  // A custom source still needs its parser: Finish waits for the copy, Continue · sample & parse exists.
  expect(screen.getByTestId('connect-continue')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));
  fireEvent.click(screen.getByTestId('connect-continue'));
  expect(await screen.findByTestId('parse-panes')).toBeTruthy();
  expect(screen.queryByRole('button', { name: /Generate with pivt|Regenerate/ })).toBeNull();
  expect(screen.queryByRole('button', { name: 'pivt' })).toBeNull();
});

it('hides every parser AI affordance when melod exists but melod:parser is denied', async () => {
  access.melod = true;
  access.permissions = new Set(['settings:system']);
  await reachCustomParser();
  expect(screen.queryByRole('button', { name: /Generate with pivt|Regenerate/ })).toBeNull();
  expect(screen.queryByRole('button', { name: 'pivt' })).toBeNull();
  expect(screen.getByText('Recommended: validate against samples')).toBeTruthy();
});

it('shows parser AI affordances only when melod and melod:parser are both present', async () => {
  access.melod = true;
  access.permissions = new Set(['settings:system', 'melod:parser']);
  await reachCustomParser();
  expect(screen.getByRole('button', { name: 'Generate with pivt' })).toBeTruthy();
  expect(screen.getByRole('button', { name: 'pivt' })).toBeTruthy();
  expect(screen.getByText('Recommended: pivt drafts the parser')).toBeTruthy();
});

it('lists repository parsers without system slugs, and imports + deploys a repository source so Connect can finish', async () => {
  renderAddFeed();
  const catalog = await screen.findByTestId('source-catalog');
  await waitFor(() => expect(within(catalog).getByText('Okta')).toBeTruthy());
  expect(within(catalog).queryByText('unknown')).toBeNull();
  expect(within(catalog).queryByText('otlp_log')).toBeNull();
  fireEvent.click(within(catalog).getByText('Okta'));
  expect((screen.getByLabelText('Source name') as HTMLInputElement).value).toBe('Okta');
  fireEvent.click(screen.getByTestId('source-continue'));
  fireEvent.click(await screen.findByTestId('details-continue'));
  fireEvent.click(await screen.findByTestId('transport-continue'));
  await waitFor(() => expect(mocks.importParser).toHaveBeenCalledWith('repo', 'okta.yaml', expect.objectContaining({ import_type: 'linked', source_type: 'okta' })));
  await waitFor(() => expect(mocks.deployLogSource).toHaveBeenCalledWith('lsrc_okta', { ocsf: { unattestedSystemInstall: true } }));
  expect(mocks.createLogSource).not.toHaveBeenCalled();
  expect(await screen.findByTestId('connect-finish')).toBeTruthy();
  expect(screen.queryByTestId('connect-continue')).toBeNull();
});

it('sends an existing source in the catalog to its detail page to add a credential', async () => {
  renderAddFeed();
  const catalog = await screen.findByTestId('source-catalog');
  fireEvent.click(await within(catalog).findByText('Palo Alto traffic'));
  await waitFor(() => expect(screen.getByTestId('location').textContent).toBe('/ingestion/log-sources/lsrc_pa?action=add-credential'));
});

it('resumes ?source=<route key> on Connect for that source', async () => {
  mocks.getLogSource.mockResolvedValue({ id: 'lsrc_pa', name: 'Palo Alto traffic', match_values: ['palo_alto_traffic'], namespace: 'default', parser_vrl: '', source_type: 'routed' });
  renderAddFeed('/ingestion/log-sources/new?source=palo_alto_traffic');
  await waitFor(() => expect(screen.getByTestId('location').textContent).toContain('source_id=lsrc_pa'));
  await waitFor(() => expect(mocks.getLogSource).toHaveBeenCalledWith('lsrc_pa'));
  expect(await screen.findByRole('button', { name: /Issue token/ })).toBeTruthy();
});

// NAN-5834: the "VRL invalid" toast only summarizes ("N errors. See
// Diagnostics"), so a failed Validate must show Diagnostics: switch to it and
// expand a collapsed side pane.
it('a failed Validate opens the Diagnostics pane, even from a collapsed pane on another tab', async () => {
  localStorage.setItem('add-feed-side-pane-collapsed', '1');
  await reachCustomParser();
  // Collapsed rail: pick Tests, then collapse again.
  fireEvent.click(screen.getByTitle('Tests'));
  fireEvent.click(await screen.findByTitle('Collapse panel'));
  expect(screen.getByTitle('Expand panel')).toBeTruthy();
  mocks.validateLogSourceVrl.mockResolvedValue({
    valid: false,
    errors: ['error[E103]: unhandled fallible assignment'],
    diagnostics: [{ severity: 'error', message: 'error[E103]: unhandled fallible assignment' }],
  });
  fireEvent.change(screen.getByLabelText('VRL'), { target: { value: '.a = upcase(.b)' } });
  fireEvent.click(screen.getByRole('button', { name: 'Validate' }));
  await waitFor(() => expect(screen.queryByTitle('Expand panel')).toBeNull());
  const diag = screen.getByRole('button', { name: /Diagnostics/ });
  expect(diag.className).toContain('bg-muted');
  expect(screen.getByRole('button', { name: /Tests/ }).className).not.toContain('bg-muted');
});

it('surfaces etch (OCSF 1.10.0) directly in Parse step with loading banner and applies etched parser', async () => {
  let resolveSynth!: (val: unknown) => void;
  mocks.forgeSynth.mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        resolveSynth = resolve;
      }),
  );
  await reachCustomParser();
  const sampleBox = screen.getByPlaceholderText(/event_type/);
  fireEvent.change(sampleBox, { target: { value: '{"ts":"2026-11-27T01:00:00Z","src_ip":"10.0.0.1"}' } });
  const etchBtn = screen.getByTestId('forge-ocsf-btn');
  expect(etchBtn.textContent).toContain('Run etch');
  expect(screen.getByTestId('vrl-agent-bundle-btn').textContent).toContain('Hand off to agent');
  expect(screen.queryByTestId('forge-ocsf-promote-btn')).toBeNull();
  fireEvent.click(etchBtn);
  expect(await screen.findByTestId('add-feed-etch-progress')).toBeTruthy();
  expect(etchBtn.textContent).toContain('Etching…');

  resolveSynth({
    promoted: false,
    parser_name: 'vercel_ocsf',
    source_type: 'vercel',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:json:vercel',
    backend_used: 'deterministic_offline',
    rounds_used: 1,
    generation: null,
    hotswap_us: 0,
    diagnostics: [],
    verification: {
      passed: true,
      gate1_compile_ok: true,
      gate2_runtime_ok: true,
      gate3_contract_ok: true,
      gate4_linter_ok: true,
      gate5_coverage_ok: true,
      samples_tested: 1,
      samples_parsed_ok: 1,
      garbage_routed_to_base: true,
      compile_us: 150,
      entity_coverage_score: 0.9,
      unmapped_ratio: 0.05,
      class_uid_distribution: { '4002': 1 },
      errors: [],
      warnings: [],
      counterexample_diff: '',
    },
    parser_vrl: '.class_uid = 4002',
    parser_yaml: 'name: vercel_ocsf\n',
  });
  await waitFor(() =>
    expect(mocks.forgeSynth).toHaveBeenCalledWith(
      {
        samples: ['{"ts":"2026-11-27T01:00:00Z","src_ip":"10.0.0.1"}'],
        source_hint: 'vercel',
        log_source_id: 'lsrc_new',
        promote: false,
      },
      { signal: expect.any(AbortSignal) },
    ),
  );
  const banner = await screen.findByTestId('add-feed-forge-result');
  expect(screen.queryByTestId('add-feed-etch-progress')).toBeNull();
  expect(banner.textContent).toContain('vercel_ocsf');
  expect(banner.textContent).toContain('OCSF 1.10.0');
  expect(banner.textContent).toContain('5-Gate Pass');
  expect(screen.getByTestId('forge-ocsf-btn').textContent).toContain('Re-run etch');
  expect((screen.getByLabelText('VRL') as HTMLTextAreaElement).value).toBe('.class_uid = 4002');
});

it('offers Syslog and Vector native on Step 3 Transport and connects without an HTTP push token', async () => {
  renderAddFeed();
  fireEvent.click(screen.getByTestId('choose-custom-source'));
  fireEvent.change(screen.getByLabelText('Source name'), { target: { value: 'SentinelFang AV' } });
  fireEvent.click(screen.getByTestId('source-continue'));
  await screen.findByTestId('feed-identifier');
  fireEvent.click(screen.getByTestId('details-continue'));
  expect(await screen.findByTestId('transport-syslog')).toBeTruthy();
  expect(screen.getByTestId('transport-vector_native')).toBeTruthy();
  fireEvent.click(within(screen.getByTestId('transport-syslog')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.createLogSource).toHaveBeenCalled());
  expect(await screen.findByTestId('native-transport-snippets')).toBeTruthy();
  expect(screen.getByTestId('first-event-panel')).toBeTruthy();
  expect(mocks.createToken).not.toHaveBeenCalled();
});

it('hides duplicate Step 4 Connect footer actions once FirstEventPanel shows live actions', async () => {
  const nowIso = new Date().toISOString();
  mocks.getStatus.mockResolvedValue({
    source_id: 'lsrc_new',
    route_key: 'vercel',
    state: 'receiving_unparsed',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: true,
    events_24h: 12,
    active_tokens: 1,
    last_seen: nowIso,
    tokens: [
      {
        credential_id: 'cred-1',
        name: 'vercel-hec',
        token_prefix: 'nit_TOKENVA',
        state: 'active',
        created_at: nowIso,
        last_used_at: nowIso,
        revocable: true,
      },
    ],
  });

  renderAddFeed();
  fireEvent.click(screen.getByTestId('choose-custom-source'));
  fireEvent.change(screen.getByLabelText('Source name'), { target: { value: 'Vercel' } });
  fireEvent.click(screen.getByTestId('source-continue'));
  await screen.findByTestId('feed-identifier');
  fireEvent.click(screen.getByTestId('details-continue'));
  fireEvent.click(within(await screen.findByTestId('transport-hec')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.createLogSource).toHaveBeenCalled());
  fireEvent.click(await screen.findByRole('button', { name: /Issue token/ }));
  await waitFor(() => expect(mocks.createToken).toHaveBeenCalled());
  fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));

  // FirstEventPanel now owns Review / edit parser + Search / Finish actions
  expect(await screen.findByTestId('first-event-review-parser-btn')).toBeTruthy();
  expect(screen.getByTestId('first-event-search-link')).toBeTruthy();

  // Duplicate Step 4 footer buttons underneath FirstEventPanel are suppressed
  expect(screen.queryByTestId('connect-continue')).toBeNull();
  expect(screen.queryByTestId('connect-finish')).toBeNull();
});

it('NAN-6201: finishing a resumed already-deployed source publishes v2 instead of redeploying stale v1', async () => {
  mocks.getLogSource.mockResolvedValue({
    id: 'lsrc_pa',
    name: 'Palo Alto traffic',
    match_values: ['palo_alto_traffic'],
    namespace: 'default',
    parser_vrl: '. = .',
    source_type: 'routed',
    deployed: true,
    enabled: true,
    lifecycle_status: 'active',
  });
  renderAddFeed('/ingestion/log-sources/new?source_id=lsrc_pa&stage=parse');
  await waitFor(() => expect(mocks.getLogSource).toHaveBeenCalledWith('lsrc_pa'));
  expect(await screen.findByTestId('parse-panes')).toBeTruthy();

  fireEvent.change(screen.getByPlaceholderText(/event_type/), {
    target: { value: '{"logName":"projects/p/logs/vpc","severity":"INFO"}' },
  });
  fireEvent.change(screen.getByLabelText('VRL'), { target: { value: '.class_uid = 4001' } });
  fireEvent.click(screen.getByTestId('parse-continue'));

  const publishBtn = (await screen.findByRole('button', { name: /Publish source/ })) as HTMLButtonElement;
  const ack = screen.queryByRole('checkbox', { name: /anyway with these warnings/ });
  if (ack) fireEvent.click(ack);
  await waitFor(() => expect(publishBtn.disabled).toBe(false));
  fireEvent.click(publishBtn);

  await waitFor(() =>
    expect(mocks.publishLogSource).toHaveBeenCalledWith('lsrc_pa', undefined, {
      ocsf: {
        ocsfSampleLogs: ['{"logName":"projects/p/logs/vpc","severity":"INFO"}'],
        acknowledgeUnattested: false,
      },
    }),
  );
  expect(mocks.deployLogSource).not.toHaveBeenCalled();
});

it('NAN-6209: every Add Log Source wizard stage renders full-width without narrow centered max-w page wrappers', async () => {
  renderAddFeed();

  const assertFullWidth = (testId: string) => {
    const el = screen.getByTestId(testId);
    expect(el.className).toContain('w-full');
    expect(el.className).not.toMatch(/max-w-\[(?:680|760|820|880|1008|1160)px\]|max-w-3xl/);
    expect(el.className).not.toContain('mx-auto');
  };

  // Stage 1: Source picker
  assertFullWidth('wizard-step-source');

  // Stage 2: Details
  fireEvent.click(screen.getByTestId('choose-custom-source'));
  fireEvent.change(screen.getByLabelText('Source name'), { target: { value: 'Vercel' } });
  fireEvent.click(screen.getByTestId('source-continue'));
  await screen.findByTestId('feed-identifier');
  assertFullWidth('wizard-step-details');

  // Stage 3: Transport
  fireEvent.click(screen.getByTestId('details-continue'));
  await screen.findByTestId('transport-hec');
  assertFullWidth('wizard-step-transport');

  // Stage 4: Connect
  fireEvent.click(within(screen.getByTestId('transport-hec')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.createLogSource).toHaveBeenCalled());
  await screen.findByRole('button', { name: /Issue token/ });
  assertFullWidth('wizard-step-connect');

  // Stage 5: Parse
  fireEvent.click(screen.getByTestId('connect-continue'));
  await screen.findByTestId('parse-panes');
  assertFullWidth('parse-step-column');

  // Stage 6: Review
  fireEvent.click(screen.getByTestId('parse-continue'));
  await screen.findByTestId('deploy-gate');
  assertFullWidth('wizard-step-review');

  // Quick connect mode also renders full-width without narrow centered traps
  fireEvent.click(screen.getByTestId('mode-quick-btn'));
  await screen.findByTestId('quick-connect-flow');
  assertFullWidth('quick-connect-flow');
});

it('NAN-6237: AddFeed Run etch unions stratified live shapes with loaded editor samples and passes log_source_id on receiving sources', async () => {
  mocks.getLogSource.mockResolvedValue({
    id: 'lsrc_pa',
    name: 'Palo Alto traffic',
    match_values: ['palo_alto_traffic'],
    namespace: 'default',
    parser_vrl: '. = .',
    source_type: 'routed',
    deployed: true,
    enabled: true,
    lifecycle_status: 'active',
  });
  mocks.getStatus.mockResolvedValue({
    source_id: 'lsrc_pa',
    route_key: 'palo_alto_traffic',
    state: 'receiving',
    deployed: true,
    lifecycle_status: 'active',
    push_capable: true,
    events_24h: 25,
    active_tokens: 1,
    tokens: [],
  });
  const editorSample = '{"subtype":"traffic","src":"10.1.1.1"}';
  const threatShape = '{"subtype":"threat","src":"10.1.1.2"}';
  mocks.forgeSamples
    // 1st call: auto-load received samples on Step 5 mount (returns editorSample)
    .mockResolvedValueOnce({
      source_type: 'palo_alto_traffic',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 1,
      unmatched_shapes_seen: 1,
      samples: [editorSample],
      shapes: [],
    })
    // 2nd call: Run etch fetches fresh stratified multi-shape catalog (returns editorSample + threatShape)
    .mockResolvedValueOnce({
      source_type: 'palo_alto_traffic',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 2,
      unmatched_shapes_seen: 1,
      samples: [editorSample, threatShape],
      shapes: [],
    });
  mocks.forgeSynth.mockResolvedValueOnce({
    promoted: false,
    parser_name: 'palo_alto_traffic_ocsf',
    source_type: 'palo_alto_traffic',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:pa:1',
    backend_used: 'deterministic_offline',
    rounds_used: 1,
    generation: null,
    hotswap_us: 0,
    diagnostics: [],
    verification: {
      passed: true,
      gate1_compile_ok: true,
      gate2_runtime_ok: true,
      gate3_contract_ok: true,
      gate4_linter_ok: true,
      gate5_coverage_ok: true,
      samples_tested: 2,
      samples_parsed_ok: 2,
      garbage_routed_to_base: true,
      compile_us: 100,
      entity_coverage_score: 0.9,
      unmapped_ratio: 0.05,
      class_uid_distribution: { '4001': 2 },
      errors: [],
      warnings: [],
      counterexample_diff: '',
    },
    parser_vrl: '.class_uid = 4001',
    parser_yaml: 'name: palo_alto_traffic_ocsf\n',
  });

  renderAddFeed('/ingestion/log-sources/new?source_id=lsrc_pa&stage=parse');
  await waitFor(() => expect(mocks.getLogSource).toHaveBeenCalledWith('lsrc_pa'));
  expect(await screen.findByTestId('parse-panes')).toBeTruthy();

  // Wait until received samples auto-load populates the textarea
  await waitFor(() =>
    expect((screen.getByTestId('forge-ocsf-btn') as HTMLButtonElement).disabled).toBe(false),
  );
  fireEvent.click(screen.getByTestId('forge-ocsf-btn'));

  await waitFor(() =>
    expect(mocks.forgeSynth).toHaveBeenCalledWith(
      {
        samples: [editorSample, threatShape],
        source_hint: 'palo_alto_traffic',
        log_source_id: 'lsrc_pa',
        promote: false,
      },
      { signal: expect.any(AbortSignal) },
    ),
  );
});

it('P2-2: AddFeed Run etch preserves multiline XML samples intact instead of splitting on bare newlines', async () => {
  mocks.forgeSynth.mockResolvedValueOnce({
    promoted: false,
    parser_name: 'vercel_ocsf',
    source_type: 'vercel',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:xml:vercel',
    backend_used: 'deterministic_offline',
    rounds_used: 1,
    generation: null,
    hotswap_us: 0,
    diagnostics: [],
    verification: {
      passed: true,
      gate1_compile_ok: true,
      gate2_runtime_ok: true,
      gate3_contract_ok: true,
      gate4_linter_ok: true,
      gate5_coverage_ok: true,
      samples_tested: 1,
      samples_parsed_ok: 1,
      garbage_routed_to_base: true,
      compile_us: 120,
      entity_coverage_score: 0.9,
      unmapped_ratio: 0.05,
      class_uid_distribution: { '3002': 1 },
      errors: [],
      warnings: [],
      counterexample_diff: '',
    },
    parser_vrl: '.class_uid = 3002',
    parser_yaml: 'name: vercel_ocsf\n',
  });

  await reachCustomParser();
  const xmlEvent = '<Event>\n  <System>\n    <EventID>4624</EventID>\n  </System>\n</Event>';
  const sampleBox = screen.getByPlaceholderText(/event_type/);
  fireEvent.change(sampleBox, { target: { value: xmlEvent } });
  fireEvent.click(screen.getByTestId('forge-ocsf-btn'));

  await waitFor(() =>
    expect(mocks.forgeSynth).toHaveBeenCalledWith(
      expect.objectContaining({
        samples: [xmlEvent],
        source_hint: 'vercel',
        log_source_id: 'lsrc_new',
      }),
      expect.anything(),
    ),
  );
});

it('P2-4: user typing into AddFeed samples textarea aborts in-flight auto loadReceivedSamples and is never overwritten', async () => {
  mocks.getLogSource.mockResolvedValue({
    id: 'lsrc_pa',
    name: 'Palo Alto traffic',
    match_values: ['palo_alto_traffic'],
    namespace: 'default',
    parser_vrl: '. = .',
    source_type: 'routed',
    deployed: true,
    enabled: true,
    lifecycle_status: 'active',
  });
  mocks.getStatus.mockResolvedValue({
    source_id: 'lsrc_pa',
    route_key: 'palo_alto_traffic',
    state: 'receiving',
    deployed: true,
    lifecycle_status: 'active',
    push_capable: true,
    events_24h: 25,
    active_tokens: 1,
    tokens: [],
  });

  let resolvePending!: (val: unknown) => void;
  let capturedSignal: AbortSignal | undefined;
  mocks.forgeSamples.mockImplementationOnce(
    (_params: unknown, opts?: { signal?: AbortSignal }) => {
      capturedSignal = opts?.signal;
      return new Promise((resolve) => {
        resolvePending = resolve;
      });
    },
  );

  renderAddFeed('/ingestion/log-sources/new?source_id=lsrc_pa&stage=parse');
  await waitFor(() => expect(mocks.forgeSamples).toHaveBeenCalledTimes(1));

  // User types custom sample while auto-load is in flight -> aborts in-flight fetch & keeps user text
  const sampleBox = (await screen.findByPlaceholderText(/event_type/)) as HTMLTextAreaElement;
  fireEvent.change(sampleBox, { target: { value: '{"user_typed":true}' } });
  expect(capturedSignal?.aborted).toBe(true);
  expect(sampleBox.value).toBe('{"user_typed":true}');

  // Late resolution MUST NOT overwrite the user's input
  resolvePending({
    source_type: 'palo_alto_traffic',
    mode: 'all',
    source: 'live_catalog',
    total_shapes_seen: 1,
    unmatched_shapes_seen: 0,
    samples: ['{"late_auto_loaded":true}'],
    shapes: [],
  });
  await Promise.resolve();
  await Promise.resolve();
  expect(sampleBox.value).toBe('{"user_typed":true}');
});
