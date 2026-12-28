// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
/** NAN-4922 (main's NAN-2599 tests, re-backed): the checklist reads the source's connect status. */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const calls = vi.hoisted(() => ({
  getStatus: vi.fn(),
  search: vi.fn(),
  testPullSource: vi.fn(),
  forgeStatus: vi.fn(),
  forgeSamples: vi.fn(),
  forgeSynth: vi.fn(),
  forgePromote: vi.fn(),
  backparseGetStatus: vi.fn(),
  backparseStart: vi.fn(),
  backparseCancel: vi.fn(),
  toast: vi.fn(),
}));
const capabilitiesState = vi.hoisted(() => ({ melod: false, canSearch: true }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: (p: string) => (p === 'search:execute' ? capabilitiesState.canSearch : true) }),
}));
vi.mock('@/hooks/use-capabilities', () => ({ useCapabilities: () => ({ capabilities: { melod: capabilitiesState.melod } }) }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: calls.toast }) }));
vi.mock('@/lib/api', () => ({
  api: {
    logSourceConnect: { getStatus: calls.getStatus },
    search: calls.search,
    testPullSource: calls.testPullSource,
    parsersForge: {
      status: calls.forgeStatus,
      samples: calls.forgeSamples,
      synth: calls.forgeSynth,
      promote: calls.forgePromote,
    },
    logSourceBackparse: {
      getStatus: calls.backparseGetStatus,
      start: calls.backparseStart,
      cancel: calls.backparseCancel,
    },
  },
}));
import { FirstEventPanel } from './FirstEventPanel';

const issuedAt = new Date(Date.now() - 20_000).toISOString();
function renderPanel(props: Partial<Parameters<typeof FirstEventPanel>[0]> = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <FirstEventPanel
          logSourceId="lsrc_1"
          credentialId="c1"
          issuedAt={issuedAt}
          sourceSlugs={['acme']}
          parserHref="/parse"
          searchField="metadata.log_source"
          {...props}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}
beforeEach(() => {
  vi.clearAllMocks();
  capabilitiesState.melod = false;
});
afterEach(cleanup);

it('shows the searchable state, the 24h count, the unparsed hint and an OCSF-scoped search link', async () => {
  const now = new Date().toISOString();
  calls.getStatus.mockResolvedValue({ source_id: 'lsrc_1', route_key: 'acme', state: 'receiving_unparsed', deployed: false, lifecycle_status: 'draft',
    push_capable: true, events_24h: 3, active_tokens: 1, last_seen: now,
    tokens: [{ credential_id: 'c1', name: 'acme-hec', token_prefix: 'nit_x', state: 'active', created_at: issuedAt, last_used_at: now, revocable: true }] });
  renderPanel();
  await waitFor(() => expect(screen.getByText('First event is searchable')).toBeTruthy());
  expect(screen.getByTestId('first-event-step-searchable').getAttribute('data-state')).toBe('done');
  expect(screen.getByTestId('first-event-counts').textContent).toContain('3');
  expect(screen.getByTestId('first-event-hint-unparsed')).toBeTruthy();
  expect(screen.getByTestId('first-event-parser-link').getAttribute('href')).toBe('/parse');
  const href = screen.getByTestId('first-event-search-link').getAttribute('href') ?? '';
  // NAN-4927: the query rides in the fragment so it never reaches server logs.
  expect(href.startsWith('/search#')).toBe(true);
  expect(new URLSearchParams(href.split('#')[1]).get('q')).toBe('metadata.log_source="acme"');
});

it('keeps waiting while nothing arrived after the token was issued', async () => {
  calls.getStatus.mockResolvedValue({ source_id: 'lsrc_1', route_key: 'acme', state: 'awaiting_data', deployed: false, lifecycle_status: 'draft',
    push_capable: true, events_24h: 0, active_tokens: 1, tokens: [] });
  renderPanel();
  await waitFor(() => expect(calls.getStatus).toHaveBeenCalled());
  expect(screen.getByText('Waiting for the first event')).toBeTruthy();
  expect(screen.getByTestId('first-event-step-received').getAttribute('data-state')).toBe('active');
});

it('auto-previews incoming raw logs, runs ocsf-forge automatically, and wires Review / edit parser + Finish & view in search when autoParse is enabled', async () => {
  const now = new Date().toISOString();
  calls.getStatus.mockResolvedValue({
    source_id: 'lsrc_1',
    route_key: 'fooz3',
    state: 'receiving_unparsed',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: true,
    events_24h: 28,
    active_tokens: 1,
    last_seen: now,
    tokens: [{ credential_id: 'c1', name: 'fooz3-http', token_prefix: 'nit_x', state: 'active', created_at: issuedAt, last_used_at: now, revocable: true }],
  });
  calls.search.mockResolvedValue({
    results: [
      { raw_data: '<130>Nov 28 15:46:37 wkstn-01 sentinelfang-av: [CRITICAL][MALWARE] sig="Trojan.Test"' },
    ],
  });
  calls.forgeStatus.mockResolvedValue({
    active_backend: 'deterministic_offline',
    via_melod: false,
    ocsf_version: '1.10.0',
    registry_generation: 2,
    total_parsers_loaded: 10,
    quarantined_fingerprints: 0,
    quarantined_events: 0,
    auto_forged_parsers: [],
    drift_telemetry: [],
  });
  calls.forgeSynth.mockResolvedValue({
    promoted: false,
    parser_name: 'fooz3_ocsf',
    source_type: 'fooz3',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:syslog:fooz3',
    backend_used: 'deterministic-offline',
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
      compile_us: 110,
      entity_coverage_score: 0.85,
      unmapped_ratio: 0.1,
      class_uid_distribution: { '2004': 1 },
      errors: [],
      warnings: [],
      counterexample_diff: '',
    },
    parser_vrl: '.class_uid = 2004',
    parser_yaml: 'name: fooz3_ocsf\n',
    vrl_code: '.class_uid = 2004',
  });

  const onReview = vi.fn();
  const onSearch = vi.fn();
  renderPanel({
    autoParse: true,
    sourceSlugs: ['fooz3'],
    sourceName: 'Fooz 3',
    onReviewParser: onReview,
    onFinishToSearch: onSearch,
  });

  const rawPreview = await screen.findByTestId('first-event-raw-preview');
  expect(rawPreview.textContent).toContain('Trojan.Test');

  await waitFor(() =>
    expect(calls.forgeSynth).toHaveBeenCalledWith(
      expect.objectContaining({
        source_hint: 'fooz3',
        log_source_id: 'lsrc_1',
        promote: false,
        provider: 'offline',
      }),
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    ),
  );
  expect(await screen.findByTestId('first-event-verification-strip')).toBeTruthy();

  fireEvent.click(screen.getByTestId('first-event-review-parser-btn'));
  expect(onReview).toHaveBeenCalledWith(
    expect.objectContaining({
      vrl: '.class_uid = 2004',
      samples: ['<130>Nov 28 15:46:37 wkstn-01 sentinelfang-av: [CRITICAL][MALWARE] sig="Trojan.Test"'],
    }),
  );

  fireEvent.click(screen.getByTestId('first-event-search-link'));
  expect(onSearch).toHaveBeenCalledWith('/search#q=metadata.log_source%3D%22fooz3%22');
});

it('shows instant deterministic 5-Gate + coverage + Parsed OCSF preview first, then upgrades in place with pivt AI and auto-promotes', async () => {
  capabilitiesState.melod = true;
  const now = new Date().toISOString();
  calls.getStatus.mockResolvedValue({
    source_id: 'lsrc_1',
    route_key: 'turntable',
    state: 'receiving_unparsed',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: true,
    events_24h: 24,
    active_tokens: 1,
    last_seen: now,
    tokens: [{ credential_id: 'c1', name: 'turntable-http', token_prefix: 'nit_x', state: 'active', created_at: issuedAt, last_used_at: now, revocable: true }],
  });
  calls.search.mockResolvedValue({
    results: [
      { raw_data: '{"kind":"edge_http","client_ip":"45.141.84.201","method":"GET","path":"/etc/passwd"}' },
    ],
  });
  calls.forgeStatus.mockResolvedValue({
    mode: 'ingest_proxy',
    active_backend: 'melod-gateway',
    via_melod: true,
    active_provider: 'anthropic',
    active_model: 'configured-model',
    ocsf_version: '1.10.0',
    registry_generation: 3,
    total_parsers_loaded: 12,
    quarantined_fingerprints: 0,
    quarantined_events: 0,
    auto_forged_parsers: [],
    drift_telemetry: [],
  });

  let resolvePivt!: (value: unknown) => void;
  const pivtPromise = new Promise((resolve) => {
    resolvePivt = resolve;
  });

  calls.forgeSynth
    .mockResolvedValueOnce({
      promoted: false,
      parser_name: 'turntable_ocsf',
      source_type: 'turntable',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:json:turntable',
      backend_used: 'deterministic-offline',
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
        compile_us: 90,
        entity_coverage_score: 0.72,
        unmapped_ratio: 0.18,
        class_uid_distribution: { '4002': 1 },
        errors: [],
        warnings: [],
        counterexample_diff: '',
        parsed_samples: [
          {
            class_uid: 4002,
            class_name: 'HTTP Activity',
            src_endpoint: { ip: '45.141.84.201' },
            http_request: { http_method: 'GET' },
          },
        ],
      },
      parser_vrl: '.class_uid = 4002',
      parser_yaml: 'name: turntable_ocsf\n# offline\n',
      vrl_code: '.class_uid = 4002',
    })
    .mockReturnValueOnce(pivtPromise);

  calls.forgePromote.mockResolvedValue({
    promoted: true,
    parser_name: 'turntable_ocsf',
    ocsf_version: '1.10.0',
    generation: 8,
    hotswap_us: 245,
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
      compile_us: 115,
      entity_coverage_score: 0.96,
      unmapped_ratio: 0.02,
      class_uid_distribution: { '4002': 1 },
      errors: [],
      warnings: [],
      counterexample_diff: '',
      parsed_samples: [
        {
          class_uid: 4002,
          class_name: 'HTTP Activity',
          src_endpoint: { ip: '45.141.84.201' },
          http_request: { http_method: 'GET', url: { path: '/etc/passwd' } },
        },
      ],
    },
  });

  const onSearchableChange = vi.fn();
  renderPanel({
    autoParse: true,
    sourceSlugs: ['turntable'],
    sourceName: 'TurnTable',
    onSearchableChange,
  });

  // Stage 1: instant offline 5-Gate + 72.0% coverage + canonical OCSF preview renders while pivt is still pending
  const strip = await screen.findByTestId('first-event-verification-strip');
  expect(strip.textContent).toContain('5-Gate Pass');
  expect(strip.textContent).toContain('72.0%');
  expect(screen.getByTestId('first-event-ai-upgrading-badge').textContent).toContain('Instant preview, upgrading with pivt');
  expect(screen.getByTestId('sample-preview-parsed-list').textContent).toContain('src_endpoint.ip=45.141.84.201');
  expect(screen.getByTestId('sample-preview-source-label').textContent).toContain('deterministic preview');
  expect(calls.forgePromote).not.toHaveBeenCalled();
  expect(onSearchableChange).toHaveBeenCalledWith(true);

  // All draft/finish action buttons are disabled with tooltip + inline hint while pivt is still upgrading
  expect((screen.getByTestId('first-event-promote-btn') as HTMLButtonElement).disabled).toBe(true);
  expect((screen.getByTestId('first-event-review-parser-btn') as HTMLButtonElement).disabled).toBe(true);
  expect((screen.getByTestId('first-event-agent-btn') as HTMLButtonElement).disabled).toBe(true);
  expect((screen.getByTestId('first-event-search-link') as HTMLButtonElement).disabled).toBe(true);
  expect(screen.getByTestId('first-event-promote-btn').parentElement?.getAttribute('title')).toContain('pivt is still upgrading');
  expect(screen.getByTestId('first-event-pivt-busy-hint').textContent).toContain('pivt is still running');

  // Stage 2: pivt finishes -> upgrades coverage & parsed OCSF preview in place and auto-promotes
  resolvePivt({
    promoted: false,
    parser_name: 'turntable_ocsf',
    source_type: 'turntable',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:json:turntable',
    backend_used: 'melod:anthropic/configured-model',
    rounds_used: 2,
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
      compile_us: 115,
      entity_coverage_score: 0.96,
      unmapped_ratio: 0.02,
      class_uid_distribution: { '4002': 1 },
      errors: [],
      warnings: [],
      counterexample_diff: '',
      parsed_samples: [
        {
          class_uid: 4002,
          class_name: 'HTTP Activity',
          src_endpoint: { ip: '45.141.84.201' },
          http_request: { http_method: 'GET', url: { path: '/etc/passwd' } },
        },
      ],
    },
    parser_vrl: '.class_uid = 4002',
    parser_yaml: 'name: turntable_ocsf\n# pivt\n',
    vrl_code: '.class_uid = 4002',
  });

  await waitFor(() =>
    expect(calls.forgePromote).toHaveBeenCalledWith(
      expect.objectContaining({
        yaml: 'name: turntable_ocsf\n# pivt\n',
        change_reason: 'connect auto-parse',
      }),
    ),
  );
  await waitFor(() => expect(screen.getByTestId('first-event-verification-strip').textContent).toContain('96.0%'));
  expect(screen.queryByTestId('first-event-ai-upgrading-badge')).toBeNull();
  const promotedBadge = screen.getByTestId('first-event-promoted-badge').textContent ?? '';
  expect(promotedBadge).toContain('Live (OCSF 1.10.0)');
  expect(promotedBadge).not.toContain('gen 8');
  expect(promotedBadge).not.toContain('245 µs');
  expect(screen.getByTestId('sample-preview-parsed-list').textContent).toContain('http_request.url.path=/etc/passwd');
  expect(screen.getByTestId('sample-preview-source-label').textContent).toBe('pivt');
  expect(screen.queryByTestId('first-event-pivt-busy-hint')).toBeNull();
});

it('keeps the instant offline draft cleanly when pivt synthesis times out in stage 2', async () => {
  capabilitiesState.melod = true;
  const now = new Date().toISOString();
  calls.getStatus.mockResolvedValue({
    source_id: 'lsrc_1',
    route_key: 'turntable',
    state: 'receiving_unparsed',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: true,
    events_24h: 12,
    active_tokens: 1,
    last_seen: now,
    tokens: [{ credential_id: 'c1', name: 'turntable-http', token_prefix: 'nit_x', state: 'active', created_at: issuedAt, last_used_at: now, revocable: true }],
  });
  calls.search.mockResolvedValue({
    results: [{ raw_data: '{"client_ip":"10.0.0.1"}' }],
  });
  calls.forgeStatus.mockResolvedValue({
    mode: 'ingest_proxy',
    active_backend: 'melod-gateway',
    via_melod: true,
    active_provider: 'anthropic',
    active_model: 'configured-model',
    ocsf_version: '1.10.0',
    registry_generation: 3,
    total_parsers_loaded: 12,
    quarantined_fingerprints: 0,
    quarantined_events: 0,
    auto_forged_parsers: [],
    drift_telemetry: [],
  });
  calls.forgeSynth
    .mockResolvedValueOnce({
      promoted: false,
      parser_name: 'turntable_ocsf',
      source_type: 'turntable',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:json:turntable',
      backend_used: 'deterministic-offline',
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
        compile_us: 80,
        entity_coverage_score: 0.81,
        unmapped_ratio: 0.12,
        class_uid_distribution: { '4001': 1 },
        errors: [],
        warnings: [],
        counterexample_diff: '',
      },
      parser_vrl: '.class_uid = 4001',
      parser_yaml: 'name: turntable_ocsf\n',
      vrl_code: '.class_uid = 4001',
    })
    .mockRejectedValueOnce(new Error('Request timeout'));

  renderPanel({ autoParse: true, sourceSlugs: ['turntable'] });

  const notice = await screen.findByTestId('first-event-ai-fallback-notice');
  expect(notice.textContent).toContain('pivt synthesis timed out');
  expect(notice.textContent).toContain('Keeping deterministic offline draft');
  expect(calls.forgeSynth).toHaveBeenCalledTimes(2);
  expect(calls.forgePromote).not.toHaveBeenCalled();
  expect(screen.getByTestId('first-event-verification-strip').textContent).toContain('81.0%');
  expect((screen.getByTestId('first-event-promote-btn') as HTMLButtonElement).disabled).toBe(false);
});

it('skips automatic pivt when offline already hits >=95%, auto-promotes immediately, and guards optional Refine with pivt against regressions', async () => {
  capabilitiesState.melod = true;
  const now = new Date().toISOString();
  calls.getStatus.mockResolvedValue({
    source_id: 'lsrc_1',
    route_key: 'win_classic',
    state: 'receiving_unparsed',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: true,
    events_24h: 8,
    active_tokens: 1,
    last_seen: now,
    tokens: [{ credential_id: 'c1', name: 'win-http', token_prefix: 'nit_x', state: 'active', created_at: issuedAt, last_used_at: now, revocable: true }],
  });
  calls.search.mockResolvedValue({
    results: [{ raw_data: 'EventCode=4624\nAccount Name:\talice\nSource Network Address:\t198.51.100.10' }],
  });
  calls.forgeStatus.mockResolvedValue({
    mode: 'ingest_proxy',
    active_backend: 'melod-gateway',
    via_melod: true,
    active_provider: 'anthropic',
    active_model: 'configured-model',
    ocsf_version: '1.10.0',
    registry_generation: 3,
    total_parsers_loaded: 12,
    quarantined_fingerprints: 0,
    quarantined_events: 0,
    auto_forged_parsers: [],
    drift_telemetry: [],
  });
  const offlineWinner = {
    promoted: false,
    parser_name: 'win_classic_ocsf',
    source_type: 'win_classic',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:section_kv:win',
    backend_used: 'deterministic-offline',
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
      samples_tested: 8,
      samples_parsed_ok: 8,
      garbage_routed_to_base: true,
      compile_us: 95,
      entity_coverage_score: 0.983,
      unmapped_ratio: 0.29,
      class_uid_distribution: { '3002': 8 },
      errors: [],
      warnings: [],
      counterexample_diff: '',
      parsed_samples: [
        {
          class_uid: 3002,
          class_name: 'Authentication',
          actor: { user: { name: 'alice' } },
          src_endpoint: { ip: '198.51.100.10' },
        },
      ],
    },
    parser_vrl: '.class_uid = 3002',
    parser_yaml: 'name: win_classic_ocsf\n# offline-98\n',
    vrl_code: '.class_uid = 3002',
  };
  calls.forgeSynth
    .mockResolvedValueOnce(offlineWinner)
    .mockResolvedValueOnce({
      ...offlineWinner,
      backend_used: 'melod:anthropic/configured-model',
      parser_yaml: 'name: win_classic_ocsf\n# pivt-81\n',
      verification: {
        ...offlineWinner.verification,
        entity_coverage_score: 0.812,
      },
    });
  calls.forgePromote.mockResolvedValue({
    promoted: true,
    parser_name: 'win_classic_ocsf',
    ocsf_version: '1.10.0',
    generation: 14,
    hotswap_us: 175,
    verification: offlineWinner.verification,
  });

  renderPanel({ autoParse: true, sourceSlugs: ['win_classic'] });

  // Fast path: skips automatic Stage 2 pivt (only 1 synth call) and auto-promotes offline immediately.
  await waitFor(() =>
    expect(calls.forgePromote).toHaveBeenCalledWith(
      expect.objectContaining({
        yaml: 'name: win_classic_ocsf\n# offline-98\n',
        change_reason: 'connect auto-parse',
      }),
    ),
  );
  expect(calls.forgeSynth).toHaveBeenCalledTimes(1);
  expect(await screen.findByTestId('first-event-promoted-badge')).toBeTruthy();
  expect(screen.getByTestId('first-event-verification-strip').textContent).toContain('98.3%');
  expect(screen.getByTestId('first-event-ai-fallback-notice').textContent).toContain('Skipped automatic pivt run');
  expect(screen.getByTestId('sample-preview-source-label').textContent).toBe('deterministic offline');

  // Optional "Refine with pivt" button is shown; clicking it runs pivt, which scores lower (81.2%) -> offline kept!
  fireEvent.click(screen.getByTestId('first-event-refine-pivt-btn'));
  await waitFor(() => expect(calls.forgeSynth).toHaveBeenCalledTimes(2));
  await waitFor(() =>
    expect(screen.getByTestId('first-event-ai-fallback-notice').textContent).toContain('98.3% vs pivt 81.2%'),
  );
  expect(calls.forgePromote).toHaveBeenCalledTimes(1);
});

it('supports Cloud Pull Peek & auto-parse before first events index and surfaces Promote / Review actions', async () => {
  calls.getStatus.mockResolvedValue({
    source_id: 'lsrc_pull',
    route_key: 'gcp_audit_live',
    state: 'awaiting_data',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: false,
    events_24h: 0,
    active_tokens: 0,
    tokens: [],
  });
  calls.testPullSource.mockResolvedValue({
    ok: true,
    provider: 'gcp_pubsub',
    summary: 'Pulled 2 messages',
    samples: [
      '{"protoPayload":{"serviceName":"storage.googleapis.com","methodName":"storage.objects.get"},"severity":"NOTICE"}',
    ],
    latency_ms: 85,
  });
  calls.forgeStatus.mockResolvedValue({
    active_backend: 'deterministic_offline',
    via_melod: false,
    ocsf_version: '1.10.0',
    registry_generation: 3,
    total_parsers_loaded: 12,
    quarantined_fingerprints: 0,
    quarantined_events: 0,
    auto_forged_parsers: [],
    drift_telemetry: [],
  });
  calls.forgeSynth.mockResolvedValue({
    promoted: false,
    parser_name: 'gcp_audit_live_ocsf',
    source_type: 'gcp_audit_live',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    backend_used: 'deterministic_offline',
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
      compile_us: 80,
      entity_coverage_score: 0.94,
      unmapped_ratio: 0.06,
      class_uid_distribution: { '6003': 1 },
      errors: [],
      warnings: [],
      counterexample_diff: '',
      parsed_samples: [{ class_uid: 6003, class_name: 'API Activity' }],
    },
    parser_vrl: '.class_uid = 6003',
    parser_yaml: 'name: gcp_audit_live_ocsf\n',
    vrl_code: '.class_uid = 6003',
  });

  const onForgeReadyChange = vi.fn();
  renderPanel({
    logSourceId: 'lsrc_pull',
    credentialId: '',
    sourceSlugs: ['gcp_audit_live'],
    autoParse: true,
    tokenless: true,
    protocol: 'gcp_pubsub',
    pullSourceConfigId: 'sc_gcp_1',
    onForgeReadyChange,
  });

  await waitFor(() => expect(calls.getStatus).toHaveBeenCalled());
  expect(screen.getByText('Waiting for the first pulled event')).toBeTruthy();
  expect(screen.getByTestId('first-event-step-issued').textContent).toContain('Cloud pull active');

  fireEvent.click(screen.getByTestId('first-event-peek-forge'));

  await waitFor(() =>
    expect(calls.testPullSource).toHaveBeenCalledWith({ source_config_id: 'sc_gcp_1', max_samples: 12 }),
  );
  await waitFor(() =>
    expect(calls.forgeSynth).toHaveBeenCalledWith(
      expect.objectContaining({
        source_hint: 'gcp_audit_live',
        log_source_id: 'lsrc_pull',
        samples: [
          '{"protoPayload":{"serviceName":"storage.googleapis.com","methodName":"storage.objects.get"},"severity":"NOTICE"}',
        ],
      }),
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    ),
  );
  expect(await screen.findByTestId('first-event-promote-btn')).toBeTruthy();
  expect(screen.getByTestId('first-event-review-parser-btn')).toBeTruthy();
  expect(onForgeReadyChange).toHaveBeenCalledWith(true);
});

it('passes backparse_recent: true and backparse_all_historical matching checkbox toggle, and shows back-parsed count and toast on promote', async () => {
  const now = new Date().toISOString();
  calls.getStatus.mockResolvedValue({
    source_id: 'lsrc_bp1',
    route_key: 'acme_vpn',
    state: 'receiving_unparsed',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: true,
    events_24h: 42,
    active_tokens: 1,
    last_seen: now,
    tokens: [{ credential_id: 'c1', name: 'acme-vpn-http', token_prefix: 'nit_x', state: 'active', created_at: issuedAt, last_used_at: now, revocable: true }],
  });
  calls.search.mockResolvedValue({
    results: [{ raw_data: '{"event":"vpn_login","user":"alice","src_ip":"198.51.100.7"}' }],
  });
  calls.forgeStatus.mockResolvedValue({
    active_backend: 'deterministic_offline',
    via_melod: false,
    ocsf_version: '1.10.0',
    registry_generation: 4,
    total_parsers_loaded: 11,
    quarantined_fingerprints: 0,
    quarantined_events: 0,
    auto_forged_parsers: [],
    drift_telemetry: [],
  });
  calls.forgeSynth.mockResolvedValue({
    promoted: false,
    parser_name: 'acme_vpn_ocsf',
    source_type: 'acme_vpn',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:json:acme_vpn',
    backend_used: 'deterministic-offline',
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
      compile_us: 75,
      entity_coverage_score: 0.92,
      unmapped_ratio: 0.08,
      class_uid_distribution: { '3002': 1 },
      errors: [],
      warnings: [],
      counterexample_diff: '',
    },
    parser_vrl: '.class_uid = 3002',
    parser_yaml: 'name: acme_vpn_ocsf\n',
    vrl_code: '.class_uid = 3002',
  });
  calls.forgePromote.mockResolvedValue({
    promoted: true,
    parser_name: 'acme_vpn_ocsf',
    ocsf_version: '1.10.0',
    generation: 19,
    hotswap_us: 130,
    backparse: {
      attempted: true,
      window_mins: 20,
      rows_scanned: 42,
      rows_reparsed: 42,
      rows_reclassified: 42,
      segments_replaced: 2,
      older_unparsed_segments: 3,
      older_unparsed_rows: 1200,
      duration_ms: 95,
      slow_job: {
        job_id: 'bp_1',
        log_source_id: 'lsrc_bp1',
        tenant_id: 'default',
        source_type: 'acme_vpn',
        status: 'queued',
        segments_replaced: 0,
        rows_scanned: 0,
        rows_reparsed: 0,
        rows_reclassified: 0,
        remaining_segments: 3,
        remaining_rows: 1200,
        initial_unparsed_segments: 3,
        initial_unparsed_rows: 1200,
        updated_at: now,
      },
    },
  });

  renderPanel({
    logSourceId: 'lsrc_bp1',
    autoParse: true,
    sourceSlugs: ['acme_vpn'],
  });

  const toggle = await screen.findByTestId('first-event-backparse-all-toggle');
  expect(toggle.getAttribute('data-state')).toBe('unchecked');
  fireEvent.click(toggle);
  expect(toggle.getAttribute('data-state')).toBe('checked');

  fireEvent.click(screen.getByTestId('first-event-promote-btn'));

  await waitFor(() =>
    expect(calls.forgePromote).toHaveBeenCalledWith(
      expect.objectContaining({
        yaml: 'name: acme_vpn_ocsf\n',
        log_source_id: 'lsrc_bp1',
        backparse_recent: true,
        backparse_all_historical: true,
      }),
    ),
  );

  expect(await screen.findByTestId('first-event-backparsed-count')).toBeTruthy();
  expect(screen.getByTestId('first-event-step-live').textContent).toContain('back-parsed 42 recent');
  expect(calls.toast).toHaveBeenCalledWith(
    expect.objectContaining({
      title: 'Parser live: acme_vpn_ocsf',
      description: expect.stringContaining('back-parsed 42 recent events into OCSF'),
    }),
  );
  expect(calls.toast).toHaveBeenCalledWith(
    expect.objectContaining({
      description: expect.stringContaining('older history queued in slow lane'),
    }),
  );
  const backparseStrip = screen.getByTestId('first-event-backparse-strip').textContent ?? '';
  expect(backparseStrip).toContain('Slow-lane back-parse running');
  expect(backparseStrip).toContain('0 parsed');
  expect(backparseStrip).toContain('1,200 remaining');
  expect(backparseStrip).not.toContain('·');
});

it('renders older unparsed banner, starts and cancels slow-lane back-parse, and never blocks Finish & view in search', async () => {
  const now = new Date().toISOString();
  calls.getStatus.mockResolvedValue({
    source_id: 'lsrc_bp2',
    route_key: 'edge_proxy',
    state: 'receiving_unparsed',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: true,
    events_24h: 1500,
    active_tokens: 1,
    last_seen: now,
    tokens: [{ credential_id: 'c1', name: 'edge-proxy-http', token_prefix: 'nit_x', state: 'active', created_at: issuedAt, last_used_at: now, revocable: true }],
  });
  calls.search.mockResolvedValue({
    results: [{ raw_data: '{"method":"GET","url":"https://example.com","status":200}' }],
  });
  calls.forgeStatus.mockResolvedValue({
    active_backend: 'deterministic_offline',
    via_melod: false,
    ocsf_version: '1.10.0',
    registry_generation: 5,
    total_parsers_loaded: 11,
    quarantined_fingerprints: 0,
    quarantined_events: 0,
    auto_forged_parsers: [],
    drift_telemetry: [],
  });
  calls.forgeSynth.mockResolvedValue({
    promoted: false,
    parser_name: 'edge_proxy_ocsf',
    source_type: 'edge_proxy',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:json:edge_proxy',
    backend_used: 'deterministic-offline',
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
      compile_us: 70,
      entity_coverage_score: 0.91,
      unmapped_ratio: 0.09,
      class_uid_distribution: { '4002': 1 },
      errors: [],
      warnings: [],
      counterexample_diff: '',
    },
    parser_vrl: '.class_uid = 4002',
    parser_yaml: 'name: edge_proxy_ocsf\n',
    vrl_code: '.class_uid = 4002',
  });
  calls.forgePromote.mockResolvedValue({
    promoted: true,
    parser_name: 'edge_proxy_ocsf',
    ocsf_version: '1.10.0',
    generation: 22,
    hotswap_us: 145,
    backparse: {
      attempted: true,
      window_mins: 20,
      rows_scanned: 80,
      rows_reparsed: 80,
      rows_reclassified: 75,
      segments_replaced: 1,
      older_unparsed_segments: 4,
      older_unparsed_rows: 2400,
      duration_ms: 110,
      slow_job: null,
    },
  });
  calls.backparseStart.mockResolvedValue({
    job_id: 'bp_2',
    log_source_id: 'lsrc_bp2',
    tenant_id: 'default',
    source_type: 'edge_proxy',
    status: 'running',
    segments_replaced: 1,
    rows_scanned: 600,
    rows_reparsed: 600,
    rows_reclassified: 580,
    remaining_segments: 3,
    remaining_rows: 1800,
    initial_unparsed_segments: 4,
    initial_unparsed_rows: 2400,
    updated_at: now,
  });
  calls.backparseCancel.mockResolvedValue({
    job_id: 'bp_2',
    log_source_id: 'lsrc_bp2',
    tenant_id: 'default',
    source_type: 'edge_proxy',
    status: 'cancelled',
    segments_replaced: 1,
    rows_scanned: 600,
    rows_reparsed: 600,
    rows_reclassified: 580,
    remaining_segments: 3,
    remaining_rows: 1800,
    initial_unparsed_segments: 4,
    initial_unparsed_rows: 2400,
    updated_at: now,
  });

  const onFinishToSearch = vi.fn();
  renderPanel({
    logSourceId: 'lsrc_bp2',
    autoParse: true,
    sourceSlugs: ['edge_proxy'],
    onFinishToSearch,
  });

  // Promote with checkbox left unchecked -> backparse_recent: true, backparse_all_historical: false
  const promoteBtn = await screen.findByTestId('first-event-promote-btn');
  fireEvent.click(promoteBtn);

  await waitFor(() =>
    expect(calls.forgePromote).toHaveBeenCalledWith(
      expect.objectContaining({
        backparse_recent: true,
        backparse_all_historical: false,
      }),
    ),
  );

  // Older unparsed banner renders with start slow-lane button
  const strip = await screen.findByTestId('first-event-backparse-strip');
  expect(strip.textContent).toContain('2,400 older unparsed events from earlier');

  fireEvent.click(screen.getByTestId('first-event-start-slow-backparse-btn'));
  await waitFor(() => expect(calls.backparseStart).toHaveBeenCalledWith('lsrc_bp2'));

  await waitFor(() => {
    const text = screen.getByTestId('first-event-backparse-strip').textContent ?? '';
    expect(text).toContain('Slow-lane back-parse running');
    expect(text).toContain('600 parsed');
    expect(text).toContain('1,800 remaining');
    expect(text).not.toContain('·');
  });
  expect(screen.getByTestId('first-event-cancel-slow-backparse-btn')).toBeTruthy();

  // Finish & view in search must remain enabled and clickable while slow-lane runs
  const finishBtn = screen.getByTestId('first-event-search-link') as HTMLButtonElement;
  expect(finishBtn.disabled).toBe(false);
  fireEvent.click(finishBtn);
  expect(onFinishToSearch).toHaveBeenCalledWith('/search#q=metadata.log_source%3D%22edge_proxy%22');

  // Cancel button stops the slow-lane job cleanly
  fireEvent.click(screen.getByTestId('first-event-cancel-slow-backparse-btn'));
  await waitFor(() => expect(calls.backparseCancel).toHaveBeenCalledWith('lsrc_bp2'));
  await waitFor(() =>
    expect(screen.getByTestId('first-event-backparse-strip').textContent).toContain('Historical back-parse cancelled'),
  );
});

it('displays prominent target OCSF class badge (single + multi-class) and amber FAB warnings before Promote', async () => {
  const now = new Date().toISOString();
  calls.getStatus.mockResolvedValue({
    source_id: 'lsrc_cls1',
    route_key: 'acme_net',
    state: 'receiving_unparsed',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: true,
    events_24h: 12,
    active_tokens: 1,
    last_seen: now,
    tokens: [{ credential_id: 'c1', name: 'acme-net', token_prefix: 'nit_x', state: 'active', created_at: issuedAt, last_used_at: now, revocable: true }],
  });
  calls.search.mockResolvedValue({
    results: [
      { raw_data: '{"proto":"tcp","src":"10.0.0.1","dst":"198.51.100.4"}' },
      { raw_data: '{"proto":"udp","qname":"api.example.com","rcode":"NOERROR"}' },
    ],
  });
  calls.forgeStatus.mockResolvedValue({
    active_backend: 'deterministic_offline',
    via_melod: false,
    ocsf_version: '1.10.0',
    registry_generation: 2,
    total_parsers_loaded: 10,
    quarantined_fingerprints: 0,
    quarantined_events: 0,
    auto_forged_parsers: [],
    drift_telemetry: [],
  });
  calls.forgeSynth.mockResolvedValue({
    promoted: false,
    parser_name: 'acme_net_ocsf',
    source_type: 'acme_net',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:json:acme_net',
    backend_used: 'deterministic-offline',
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
      compile_us: 95,
      entity_coverage_score: 0.88,
      unmapped_ratio: 0.08,
      class_uid_distribution: { '4001': 1, '4003': 1 },
      errors: [],
      warnings: [
        {
          gate: 'Gate4',
          code: 'FAB-001',
          attribute_path: 'connection_info.direction_id',
          message: 'Compiler synthesized default direction_id=0 because raw sample omitted direction',
          suggestion: 'Map explicit direction field if present in future samples',
        },
      ],
      counterexample_diff: '',
      parsed_samples: [
        { class_uid: 4001, class_name: 'Network Activity', src_endpoint: { ip: '10.0.0.1' } },
        { class_uid: 4003, class_name: 'DNS Activity', query: { hostname: 'api.example.com' } },
      ],
    },
    parser_vrl: '.class_uid = 4001',
    parser_yaml: 'name: acme_net_ocsf\n',
    vrl_code: '.class_uid = 4001',
  });

  renderPanel({
    logSourceId: 'lsrc_cls1',
    autoParse: true,
    sourceSlugs: ['acme_net'],
  });

  const classBadge = await screen.findByTestId('first-event-target-class-badge');
  expect(classBadge.textContent).toContain('4001 Network Activity');
  expect(classBadge.textContent).toContain('4003 DNS Activity');
  expect(classBadge.className).not.toContain('text-warning');

  const warningsBox = await screen.findByTestId('first-event-verification-warnings');
  expect(warningsBox.textContent).toContain('[Gate4 / FAB-001]');
  expect(warningsBox.textContent).toContain('connection_info.direction_id');
  expect(warningsBox.textContent).toContain('Compiler synthesized default direction_id=0');
  expect(screen.getByTestId('first-event-promote-btn')).toBeTruthy();
});

it('highlights Base Event (0) target class badge in amber and resolves built-in OCSF class names without parsed_samples', async () => {
  const now = new Date().toISOString();
  calls.getStatus.mockResolvedValue({
    source_id: 'lsrc_cls0',
    route_key: 'mystery_feed',
    state: 'receiving_unparsed',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: true,
    events_24h: 4,
    active_tokens: 1,
    last_seen: now,
    tokens: [{ credential_id: 'c1', name: 'mystery', token_prefix: 'nit_x', state: 'active', created_at: issuedAt, last_used_at: now, revocable: true }],
  });
  calls.search.mockResolvedValue({
    results: [{ raw_data: 'opaque unstructured blob 12345' }],
  });
  calls.forgeStatus.mockResolvedValue({
    active_backend: 'deterministic_offline',
    via_melod: false,
    ocsf_version: '1.10.0',
    registry_generation: 2,
    total_parsers_loaded: 10,
    quarantined_fingerprints: 0,
    quarantined_events: 0,
    auto_forged_parsers: [],
    drift_telemetry: [],
  });
  calls.forgeSynth.mockResolvedValue({
    promoted: false,
    parser_name: 'mystery_feed_ocsf',
    source_type: 'mystery_feed',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:raw:mystery',
    backend_used: 'deterministic-offline',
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
      compile_us: 80,
      entity_coverage_score: 0.4,
      unmapped_ratio: 0.6,
      class_uid_distribution: { '0': 1 },
      errors: [],
      warnings: [],
      counterexample_diff: '',
    },
    parser_vrl: '.class_uid = 0',
    parser_yaml: 'name: mystery_feed_ocsf\n',
    vrl_code: '.class_uid = 0',
  });

  renderPanel({
    logSourceId: 'lsrc_cls0',
    autoParse: true,
    sourceSlugs: ['mystery_feed'],
  });

  const classBadge = await screen.findByTestId('first-event-target-class-badge');
  expect(classBadge.textContent).toContain('0 Base Event');
  expect(classBadge.className).toContain('text-warning');
  expect(screen.queryByTestId('first-event-verification-warnings')).toBeNull();
});

it('defaults searchField to OCSF metadata.log_source and gates search link/auto-parse on search:execute', async () => {
  const now = new Date().toISOString();
  calls.getStatus.mockResolvedValue({
    source_id: 'lsrc_perm',
    route_key: 'okta_logs',
    state: 'receiving_unparsed',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: true,
    events_24h: 3,
    active_tokens: 1,
    last_seen: now,
    tokens: [{ credential_id: 'c1', name: 'okta', token_prefix: 'nit_x', state: 'active', created_at: issuedAt, last_used_at: now, revocable: true }],
  });

  // 1) With search:execute: default search link uses OCSF metadata.log_source
  capabilitiesState.canSearch = true;
  renderPanel({ logSourceId: 'lsrc_perm', autoParse: false });
  const link = (await screen.findByTestId('first-event-search-link')) as HTMLAnchorElement;
  expect(decodeURIComponent(link.getAttribute('href') ?? '')).toContain('metadata.log_source="okta_logs"');

  // 2) Without search:execute: search link is hidden and auto-parse never calls api.search
  cleanup();
  calls.search.mockClear();
  capabilitiesState.canSearch = false;
  renderPanel({ logSourceId: 'lsrc_perm', autoParse: true, sourceSlugs: ['okta_logs'] });
  await screen.findByTestId('first-event-panel');
  expect(screen.queryByTestId('first-event-search-link')).toBeNull();
  expect(calls.search).not.toHaveBeenCalled();
  capabilitiesState.canSearch = true;
});

it('prefers stratified /api/parsers/forge/samples (limit 256) and passes log_source_id during auto-parse (NAN-6237)', async () => {
  const now = new Date().toISOString();
  calls.getStatus.mockResolvedValue({
    source_id: 'lsrc_strat',
    route_key: 'gcp_logging',
    state: 'receiving_unparsed',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: true,
    events_24h: 40,
    active_tokens: 1,
    last_seen: now,
    tokens: [{ credential_id: 'c1', name: 'gcp-http', token_prefix: 'nit_x', state: 'active', created_at: issuedAt, last_used_at: now, revocable: true }],
  });
  const shape1 = '{"logName":"nat_flows","src_ip":"10.0.0.1"}';
  const shape2 = '{"logName":"vpc_flows","src_ip":"10.0.0.2"}';
  calls.forgeSamples.mockResolvedValueOnce({
    source_type: 'gcp_logging',
    mode: 'all',
    source: 'live_catalog',
    total_shapes_seen: 2,
    unmatched_shapes_seen: 2,
    samples: [shape1, shape2],
    shapes: [],
  });
  calls.forgeStatus.mockResolvedValue({
    active_backend: 'deterministic_offline',
    via_melod: false,
    ocsf_version: '1.10.0',
    registry_generation: 2,
    total_parsers_loaded: 10,
    quarantined_fingerprints: 0,
    quarantined_events: 0,
    auto_forged_parsers: [],
    drift_telemetry: [],
  });
  calls.forgeSynth.mockResolvedValueOnce({
    promoted: false,
    parser_name: 'gcp_logging_ocsf',
    source_type: 'gcp_logging',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:gcp:1',
    backend_used: 'deterministic-offline',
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
    parser_yaml: 'name: gcp_logging_ocsf\n',
    vrl_code: '.class_uid = 4001',
  });

  renderPanel({
    logSourceId: 'lsrc_strat',
    autoParse: true,
    sourceSlugs: ['gcp_logging'],
  });

  await waitFor(() =>
    expect(calls.forgeSamples).toHaveBeenCalledWith(
      {
        source_type: 'gcp_logging',
        log_source_id: 'lsrc_strat',
        mode: 'all',
        limit: 256,
      },
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    ),
  );
  await waitFor(() =>
    expect(calls.forgeSynth).toHaveBeenCalledWith(
      expect.objectContaining({
        samples: [shape1, shape2],
        source_hint: 'gcp_logging',
        log_source_id: 'lsrc_strat',
        promote: false,
      }),
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    ),
  );
  expect(calls.search).not.toHaveBeenCalled();
});

it('unions initialSamples with stratified shapes, falls back to search on forgeSamples error/oversized-only, and skips forgeSamples on UDM (P1-1 / P2-3 / P3-1)', async () => {
  const now = new Date().toISOString();
  const baseStatus = {
    source_id: 'lsrc_u1',
    route_key: 'gcp_logging',
    state: 'receiving_unparsed',
    deployed: false,
    lifecycle_status: 'draft',
    push_capable: true,
    events_24h: 15,
    active_tokens: 1,
    last_seen: now,
    tokens: [{ credential_id: 'c1', name: 'gcp-http', token_prefix: 'nit_x', state: 'active', created_at: issuedAt, last_used_at: now, revocable: true }],
  };
  const baseOfflineStatus = {
    active_backend: 'deterministic_offline',
    via_melod: false,
    ocsf_version: '1.10.0',
    registry_generation: 2,
    total_parsers_loaded: 10,
    quarantined_fingerprints: 0,
    quarantined_events: 0,
    auto_forged_parsers: [],
    drift_telemetry: [],
  };
  const baseSynthResp = {
    promoted: false,
    parser_name: 'gcp_logging_ocsf',
    source_type: 'gcp_logging',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:gcp:1',
    backend_used: 'deterministic-offline',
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
    parser_yaml: 'name: gcp_logging_ocsf\n',
    vrl_code: '.class_uid = 4001',
  };

  // 1) overrideSamples (initialSamples) + stratifiedSamples unioning (overrideSamples preserved first!)
  const peeked = '{"logName":"pull_peek","src_ip":"10.1.0.1"}';
  const catalogShape = '{"logName":"nat_flows","src_ip":"10.1.0.2"}';
  calls.getStatus.mockResolvedValue({ ...baseStatus, state: 'awaiting_data', events_24h: 0 });
  calls.forgeSamples.mockResolvedValueOnce({
    source_type: 'gcp_logging',
    mode: 'all',
    source: 'live_catalog',
    total_shapes_seen: 2,
    unmatched_shapes_seen: 1,
    samples: [peeked, catalogShape],
    shapes: [],
  });
  calls.forgeStatus.mockResolvedValue(baseOfflineStatus);
  calls.forgeSynth.mockResolvedValue(baseSynthResp);

  renderPanel({
    logSourceId: 'lsrc_u1',
    autoParse: true,
    sourceSlugs: ['gcp_logging'],
    initialSamples: [peeked],
  });
  await waitFor(() =>
    expect(calls.forgeSynth).toHaveBeenCalledWith(
      expect.objectContaining({
        samples: [peeked, catalogShape],
        log_source_id: 'lsrc_u1',
      }),
      expect.anything(),
    ),
  );
  cleanup();

  // 2) Explicit forgeSamples error falls back cleanly to api.search (skipping >128 KiB before selectDiverseSamples)
  vi.clearAllMocks();
  calls.getStatus.mockResolvedValue(baseStatus);
  calls.forgeStatus.mockResolvedValue(baseOfflineStatus);
  calls.forgeSynth.mockResolvedValue(baseSynthResp);
  calls.forgeSamples.mockRejectedValueOnce(new Error('503 ingest proxy down'));
  calls.search.mockResolvedValueOnce({
    results: [
      { raw_data: 'Z'.repeat(130 * 1024) },
      { raw_data: '{"logName":"search_fallback","src_ip":"10.2.0.1"}' },
    ],
  });

  renderPanel({
    logSourceId: 'lsrc_u1',
    autoParse: true,
    sourceSlugs: ['gcp_logging'],
  });
  await waitFor(() =>
    expect(calls.forgeSynth).toHaveBeenCalledWith(
      expect.objectContaining({
        samples: ['{"logName":"search_fallback","src_ip":"10.2.0.1"}'],
        log_source_id: 'lsrc_u1',
      }),
      expect.anything(),
    ),
  );
  expect(calls.search).toHaveBeenCalledTimes(1);
  cleanup();

  // 3) Oversized-only forgeSamples falls through cleanly to api.search (P3-1)
  vi.clearAllMocks();
  calls.getStatus.mockResolvedValue(baseStatus);
  calls.forgeStatus.mockResolvedValue(baseOfflineStatus);
  calls.forgeSynth.mockResolvedValue(baseSynthResp);
  calls.forgeSamples.mockResolvedValueOnce({
    source_type: 'gcp_logging',
    mode: 'all',
    source: 'live_catalog',
    total_shapes_seen: 1,
    unmatched_shapes_seen: 1,
    samples: ['Y'.repeat(130 * 1024)],
    shapes: [],
  });
  calls.search.mockResolvedValueOnce({
    results: [{ raw_data: '{"logName":"recovered_after_bound"}' }],
  });
  renderPanel({
    logSourceId: 'lsrc_u1',
    autoParse: true,
    sourceSlugs: ['gcp_logging'],
  });
  await waitFor(() =>
    expect(calls.forgeSynth).toHaveBeenCalledWith(
      expect.objectContaining({
        samples: ['{"logName":"recovered_after_bound"}'],
      }),
      expect.anything(),
    ),
  );
  cleanup();

  // 4) Non-OCSF (UDM) deployment skips /api/parsers/forge/samples completely (P1-1)
  vi.clearAllMocks();
  calls.getStatus.mockResolvedValue(baseStatus);
  calls.forgeStatus.mockResolvedValue(baseOfflineStatus);
  calls.forgeSynth.mockResolvedValue(baseSynthResp);
  calls.search.mockResolvedValueOnce({
    results: [{ raw_data: '{"udm":"sample"}' }],
  });
  const udmClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  udmClient.setQueryData(['schema-fields'], { schema: 'udm', fields: [] });
  render(
    <QueryClientProvider client={udmClient}>
      <MemoryRouter>
        <FirstEventPanel
          logSourceId="lsrc_u1"
          credentialId="c1"
          issuedAt={issuedAt}
          sourceSlugs={['gcp_logging']}
          parserHref="/parse"
          searchField="source_type"
          autoParse
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await waitFor(() => expect(calls.search).toHaveBeenCalledTimes(1));
  expect(calls.forgeSamples).not.toHaveBeenCalled();
});
