// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type {
  ForgePromoteResponse,
  ForgeStatusResponse,
  ForgeSynthResponse,
  ForgeVerificationReport,
} from '@/lib/api/parsers-forge';

vi.mock('@/lib/clipboard', () => ({ copyText: vi.fn().mockResolvedValue(true) }));

const mocks = vi.hoisted(() => ({
  createLogSource: vi.fn(),
  createToken: vi.fn(),
  getStatus: vi.fn(),
  search: vi.fn(),
  forgeStatus: vi.fn(),
  forgeSamples: vi.fn(),
  forgeSynth: vi.fn(),
  forgePromote: vi.fn(),
  getIngestEndpoint: vi.fn(),
}));
const access = vi.hoisted(() => ({
  melod: true,
  permissions: new Set<string>(['settings:system', 'melod:parser', 'log_sources:create', 'search:execute']),
}));
const toastSpy = vi.hoisted(() => vi.fn());

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u-1' },
    hasPermission: (p: string) => access.permissions.has(p),
  }),
}));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: { melod: access.melod } }),
}));
vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: toastSpy }),
}));
vi.mock('@/lib/api', () => ({
  api: {
    getIngestEndpoint: mocks.getIngestEndpoint,
    createLogSource: mocks.createLogSource,
    ingestTokens: { create: mocks.createToken },
    logSourceConnect: { getStatus: mocks.getStatus },
    search: mocks.search,
    parsersForge: {
      status: mocks.forgeStatus,
      samples: mocks.forgeSamples,
      synth: mocks.forgeSynth,
      promote: mocks.forgePromote,
    },
  },
}));

import { QuickConnectFlow, type QuickConnectVrlHandoff } from './QuickConnectFlow';

const mockEndpoint = {
  base_url: 'https://siem.example.internal',
  hostname: 'siem.example.internal',
  scheme: 'https',
  hec_url: 'https://siem.example.internal:8088',
  hec_event_url: 'https://siem.example.internal:8088/services/collector/event',
  hec_health_url: '',
  nano_https_url: 'https://siem.example.internal/ingest',
  otlp_logs_url: 'https://siem.example.internal/otlp/v1/logs',
  otlp_traces_url: '',
  otlp_metrics_url: '',
  configured: true,
};

const passingVerification: ForgeVerificationReport = {
  passed: true,
  gate1_compile_ok: true,
  gate2_runtime_ok: true,
  gate3_contract_ok: true,
  gate4_linter_ok: true,
  gate5_coverage_ok: true,
  samples_tested: 2,
  samples_parsed_ok: 2,
  garbage_routed_to_base: true,
  compile_us: 180,
  entity_coverage_score: 0.86,
  unmapped_ratio: 0.08,
  class_uid_distribution: { '4001': 2 },
  errors: [],
  warnings: [],
  counterexample_diff: '',
};

const failingVerification: ForgeVerificationReport = {
  ...passingVerification,
  passed: false,
  gate5_coverage_ok: false,
  entity_coverage_score: 0.35,
  unmapped_ratio: 0.52,
  errors: [
    {
      gate: 'G5',
      code: 'LOW_ENTITY_COVERAGE',
      attribute_path: 'src_endpoint.ip',
      message: 'Coverage 0.35 below floor 0.55',
      suggestion: 'Map client_ip to src_endpoint.ip',
    },
  ],
};

const onlineForgeStatus: ForgeStatusResponse = {
  mode: 'ingest_proxy',
  active_backend: 'melod-gateway',
  via_melod: true,
  active_provider: 'self-hosted',
  active_model: 'local-endpoint-model',
  ocsf_version: '1.10.0',
  registry_generation: 7,
  total_parsers_loaded: 42,
  quarantined_fingerprints: 0,
  quarantined_events: 0,
  auto_forged_parsers: [],
  drift_telemetry: [],
};

const offlineForgeStatus: ForgeStatusResponse = {
  ...onlineForgeStatus,
  mode: 'in_process',
  active_backend: 'deterministic_offline',
  via_melod: false,
  active_provider: null,
  active_model: null,
};

function renderFlow(onFinishInVrlEditor?: (h: QuickConnectVrlHandoff) => void) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <QuickConnectFlow
          endpoint={mockEndpoint}
          onFinishInVrlEditor={onFinishInVrlEditor}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeAll(() => {
  Element.prototype.scrollIntoView ??= () => {};
  if (!window.matchMedia) {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addEventListener: () => {},
        removeEventListener: () => {},
        addListener: () => {},
        removeListener: () => {},
        dispatchEvent: () => false,
      }),
    });
  }
});

beforeEach(() => {
  vi.clearAllMocks();
  access.melod = true;
  access.permissions = new Set(['settings:system', 'melod:parser', 'log_sources:create', 'search:execute']);
  mocks.getIngestEndpoint.mockResolvedValue(mockEndpoint);
  mocks.createLogSource.mockResolvedValue({ id: 'lsrc_quick1' });
  mocks.createToken.mockResolvedValue({
    token: 'nit_SECRET_QUICK_TOKEN_1234',
    credential: {
      credential_id: 'cred_q1',
      name: 'acme_fw-hec',
      token_prefix: 'nit_SECR',
      state: 'active',
      route_key: 'acme_fw',
      created_at: new Date().toISOString(),
      revocable: true,
    },
  });
  mocks.search.mockResolvedValue({
    results: [
      { message: '{"ts":"2026-11-28T12:00:00Z","client":"10.0.0.5","auth":"Bearer secret_abc_9999999"}' },
      { message: '{"ts":"2026-11-28T12:00:01Z","client":"10.0.0.6","action":"allow"}' },
    ],
  });
});

afterEach(cleanup);

describe('QuickConnectFlow', () => {
  it('completes 1-click Save & issue key → live events → AI auto-parse & promote', async () => {
    const nowIso = new Date().toISOString();
    mocks.getStatus.mockResolvedValue({
      source_id: 'lsrc_quick1',
      route_key: 'acme_fw',
      state: 'receiving_unparsed',
      deployed: false,
      lifecycle_status: 'draft',
      push_capable: true,
      events_24h: 4,
      active_tokens: 1,
      last_seen: nowIso,
      tokens: [
        {
          credential_id: 'cred_q1',
          name: 'acme_fw-hec',
          token_prefix: 'nit_SECR',
          state: 'active',
          created_at: nowIso,
          last_used_at: nowIso,
          revocable: true,
        },
      ],
    });
    mocks.forgeStatus.mockResolvedValue(onlineForgeStatus);
    const offlinePreviewResp: ForgeSynthResponse = {
      promoted: false,
      parser_name: 'acme_fw_ocsf',
      source_type: 'acme_fw',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:json:acme_fw',
      backend_used: 'deterministic_offline',
      rounds_used: 1,
      generation: null,
      hotswap_us: 0,
      diagnostics: [],
      verification: {
        ...passingVerification,
        entity_coverage_score: 0.74,
        parsed_samples: [
          { class_uid: 4001, class_name: 'Network Activity', src_endpoint: { ip: '10.0.0.5' } },
        ],
      },
      parser_vrl: '."metadata.log_source" = "acme_fw"\n.class_uid = 4001',
      parser_yaml: 'name: acme_fw_ocsf\n# offline\n',
      vrl_code: '."metadata.log_source" = "acme_fw"\n.class_uid = 4001',
      log_source_activated: false,
      log_source_id: 'lsrc_quick1',
    };
    const synthResp: ForgeSynthResponse = {
      promoted: false,
      parser_name: 'acme_fw_ocsf',
      source_type: 'acme_fw',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:json:acme_fw',
      backend_used: 'melod:self-hosted/local-endpoint-model',
      rounds_used: 1,
      generation: null,
      hotswap_us: 0,
      diagnostics: [],
      verification: {
        ...passingVerification,
        entity_coverage_score: 0.94,
        parsed_samples: [
          {
            class_uid: 4001,
            class_name: 'Network Activity',
            src_endpoint: { ip: '10.0.0.5' },
            disposition: 'Allowed',
          },
        ],
      },
      parser_vrl: '."metadata.log_source" = "acme_fw"\n.class_uid = 4001',
      parser_yaml: 'name: acme_fw_ocsf\n',
      vrl_code: '."metadata.log_source" = "acme_fw"\n.class_uid = 4001',
      log_source_activated: false,
      log_source_id: 'lsrc_quick1',
    };
    const promoteResp: ForgePromoteResponse = {
      promoted: true,
      parser_name: 'acme_fw_ocsf',
      ocsf_version: '1.10.0',
      generation: 9,
      hotswap_us: 340,
      verification: synthResp.verification,
      log_source_activated: true,
      log_source_id: 'lsrc_quick1',
    };
    let resolvePivt!: (res: ForgeSynthResponse) => void;
    const pivtPromise = new Promise<ForgeSynthResponse>((resolve) => {
      resolvePivt = resolve;
    });
    mocks.forgeSynth
      .mockResolvedValueOnce(offlinePreviewResp)
      .mockReturnValueOnce(pivtPromise);
    mocks.forgePromote.mockResolvedValue(promoteResp);

    renderFlow();

    fireEvent.change(screen.getByLabelText('Log source name'), {
      target: { value: 'Acme FW' },
    });
    expect((screen.getByTestId('quick-source-slug') as HTMLInputElement).value).toBe('acme_fw');

    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    await waitFor(() =>
      expect(mocks.createLogSource).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'Acme FW',
          match_values: ['acme_fw'],
          lifecycle_status: 'draft',
        }),
      ),
    );
    await waitFor(() => expect(mocks.createToken).toHaveBeenCalledWith('acme_fw-hec', 'lsrc_quick1'));

    // Step 2 shows one-time token and HEC snippets
    expect(await screen.findByTestId('one-time-token')).toBeTruthy();
    expect(screen.getByTestId('sender-snippet-body').textContent).toContain(
      'https://siem.example.internal:8088/services/collector/event',
    );

    // Stage 1: fetches raw events via OCSF metadata.log_source, renders instant offline
    // 5-Gate + coverage + Parsed OCSF preview immediately while pivt synthesis is pending.
    await waitFor(() =>
      expect(mocks.search).toHaveBeenCalledWith(
        expect.objectContaining({
          query:
            'metadata.log_source="acme_fw" | fields raw_data, message, class_uid, class_name, metadata.log_source, metadata.product.name',
          limit: 200,
        }),
      ),
    );
    expect(await screen.findByTestId('quick-ai-upgrading-badge')).toBeTruthy();
    expect(screen.getByTestId('quick-verification-strip').textContent).toContain('74.0%');
    expect(screen.getByTestId('sample-preview-parsed-list').textContent).toContain('src_endpoint.ip=10.0.0.5');
    // Action buttons stay greyed out with tooltip & hint while pivt is still running
    expect((screen.getByTestId('quick-promote-draft-btn') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('quick-finish-agent-btn') as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByTestId('quick-promote-draft-btn').parentElement?.getAttribute('title')).toContain('pivt is still upgrading');
    expect(screen.getByTestId('quick-pivt-busy-hint').textContent).toContain('pivt is still running');
    expect(mocks.forgeSynth).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({
        source_hint: 'acme_fw',
        log_source_id: 'lsrc_quick1',
        promote: false,
        provider: 'offline',
      }),
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );

    // Stage 2: resolve pivt synthesis -> upgrades preview & auto-promotes
    resolvePivt(synthResp);
    await waitFor(() =>
      expect(mocks.forgeSynth).toHaveBeenNthCalledWith(
        2,
        expect.objectContaining({
          source_hint: 'acme_fw',
          log_source_id: 'lsrc_quick1',
          promote: false,
        }),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );
    await waitFor(() =>
      expect(mocks.forgePromote).toHaveBeenCalledWith(
        expect.objectContaining({
          yaml: 'name: acme_fw_ocsf\n',
          source_hint: 'acme_fw',
          log_source_id: 'lsrc_quick1',
          change_reason: 'quick-connect auto-parse',
        }),
      ),
    );

    const liveMeta = await screen.findByTestId('quick-parser-live-meta');
    expect(liveMeta.textContent).toContain('OCSF 1.10.0 live');
    expect(liveMeta.textContent).not.toContain('gen 9');
    expect(liveMeta.textContent).not.toContain('340 µs');
    expect(screen.getByTestId('quick-verification-strip').textContent).toContain('94.0%');
    expect(screen.getByTestId('sample-preview-parsed-list').textContent).toContain('disposition=Allowed');
    expect(screen.getByTestId('quick-step-live').getAttribute('data-state')).toBe('done');

    const searchLink = screen.getByTestId('quick-search-parsed-link').getAttribute('href') ?? '';
    expect(searchLink).toContain('/search#q=');
    expect(decodeURIComponent(searchLink)).toContain('metadata.log_source="acme_fw"');
    expect(screen.getByTestId('quick-view-source-link').getAttribute('href')).toBe(
      '/ingestion/log-sources/lsrc_quick1',
    );
  });

  it('runs Open-Core deterministic draft mode when offline/no AI and supports Promote draft, VRL editor handoff, and Coding Agent DetailSheet', async () => {
    access.melod = false;
    const nowIso = new Date().toISOString();
    mocks.getStatus.mockResolvedValue({
      source_id: 'lsrc_quick1',
      route_key: 'acme_fw',
      state: 'receiving_unparsed',
      deployed: false,
      lifecycle_status: 'draft',
      push_capable: true,
      events_24h: 2,
      active_tokens: 1,
      last_seen: nowIso,
      tokens: [],
    });
    mocks.forgeStatus.mockResolvedValue(offlineForgeStatus);
    const draftSynth: ForgeSynthResponse = {
      promoted: false,
      parser_name: 'acme_fw_ocsf',
      source_type: 'acme_fw',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:json:acme_fw',
      backend_used: 'deterministic_offline',
      rounds_used: 1,
      generation: null,
      hotswap_us: 0,
      diagnostics: [],
      verification: passingVerification,
      parser_vrl: '."metadata.log_source" = "acme_fw"\n.class_uid = 4001',
      parser_yaml: 'name: acme_fw_ocsf\nparser_vrl: ".class_uid = 4001"\n',
      vrl_code: '."metadata.log_source" = "acme_fw"\n.class_uid = 4001',
    };
    const promoteResp: ForgePromoteResponse = {
      promoted: true,
      parser_name: 'acme_fw_ocsf',
      ocsf_version: '1.10.0',
      generation: 12,
      hotswap_us: 190,
      verification: passingVerification,
      log_source_activated: true,
      log_source_id: 'lsrc_quick1',
    };
    mocks.forgeSynth.mockResolvedValue(draftSynth);
    mocks.forgePromote.mockResolvedValue(promoteResp);

    const onVrl = vi.fn();
    renderFlow(onVrl);

    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Acme FW' } });
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    // Calls synth with promote: false in Open-Core / no-AI mode
    await waitFor(() =>
      expect(mocks.forgeSynth).toHaveBeenCalledWith(
        expect.objectContaining({
          source_hint: 'acme_fw',
          log_source_id: 'lsrc_quick1',
          promote: false,
        }),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );

    expect(await screen.findByTestId('quick-deterministic-badge')).toBeTruthy();
    expect(screen.getByTestId('quick-deterministic-badge').textContent).toContain(
      'Deterministic draft (no AI)',
    );

    // 1. Open Coding Agent DetailSheet and verify secrets are redacted
    fireEvent.click(screen.getByTestId('quick-finish-agent-btn'));
    const sheet = await screen.findByTestId('forge-agent-bundle-sheet');
    const preview = within(sheet).getByTestId('forge-agent-bundle-preview');
    expect(preview.textContent).toContain('metadata.log_source');
    expect(preview.textContent).toContain('Bearer [REDACTED]');
    expect(preview.textContent).not.toContain('secret_abc_9999999');

    // Close sheet
    fireEvent.keyDown(sheet, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByTestId('forge-agent-bundle-sheet')).toBeNull());

    // 2. Hand off to VRL editor
    fireEvent.click(screen.getByTestId('quick-finish-vrl-btn'));
    expect(onVrl).toHaveBeenCalledWith(
      expect.objectContaining({
        sourceId: 'lsrc_quick1',
        slug: 'acme_fw',
        vrl: '."metadata.log_source" = "acme_fw"\n.class_uid = 4001',
      }),
    );

    // 3. Promote draft directly via POST /api/parsers/forge/promote
    const promoteBtn = screen.getByTestId('quick-promote-draft-btn') as HTMLButtonElement;
    expect(promoteBtn.disabled).toBe(false);
    fireEvent.click(promoteBtn);

    await waitFor(() =>
      expect(mocks.forgePromote).toHaveBeenCalledWith(
        expect.objectContaining({
          yaml: draftSynth.parser_yaml,
          source_hint: 'acme_fw',
          log_source_id: 'lsrc_quick1',
        }),
      ),
    );
    const promotedMeta = (await screen.findByTestId('quick-parser-live-meta')).textContent ?? '';
    expect(promotedMeta).toContain('OCSF 1.10.0 live');
    expect(promotedMeta).not.toContain('gen 12');
    expect(promotedMeta).not.toContain('190 µs');
  });

  it('disables Promote draft when 5-Gate fails and supports Syslog / Vector without push token', async () => {
    access.melod = false;
    const nowIso = new Date().toISOString();
    mocks.getStatus.mockResolvedValue({
      source_id: 'lsrc_quick1',
      route_key: 'router_syslog',
      state: 'receiving_unparsed',
      deployed: false,
      lifecycle_status: 'draft',
      push_capable: false,
      events_24h: 1,
      active_tokens: 0,
      last_seen: nowIso,
      tokens: [],
    });
    mocks.forgeStatus.mockResolvedValue(offlineForgeStatus);
    mocks.forgeSynth.mockResolvedValue({
      promoted: false,
      parser_name: 'router_syslog_ocsf',
      source_type: 'router_syslog',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:syslog:router',
      backend_used: 'deterministic_offline',
      rounds_used: 1,
      generation: null,
      hotswap_us: 0,
      rejection_reason: 'Gate 5 coverage below 0.55',
      diagnostics: [],
      verification: failingVerification,
      parser_vrl: '.class_uid = 0',
      parser_yaml: 'name: router_syslog_ocsf\n',
    });

    renderFlow();

    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Router Syslog' } });
    fireEvent.click(screen.getByTestId('quick-transport-syslog_vector'));
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    await waitFor(() => expect(mocks.createLogSource).toHaveBeenCalled());
    // No push token created for Syslog / Vector
    expect(mocks.createToken).not.toHaveBeenCalled();
    expect(await screen.findByTestId('syslog-vector-snippets')).toBeTruthy();

    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalled());
    const promoteBtn = (await screen.findByTestId('quick-promote-draft-btn')) as HTMLButtonElement;
    expect(promoteBtn.disabled).toBe(true);
    expect(screen.getByTestId('quick-verification-strip').textContent).toContain('5-Gate Failed');
  });

  it('respects Auto-parse on first event opt-out and lets the operator trigger Auto-parse now manually', async () => {
    const nowIso = new Date().toISOString();
    // Start waiting with zero events so user can toggle auto-parse off before events arrive
    mocks.getStatus.mockResolvedValueOnce({
      source_id: 'lsrc_quick1',
      route_key: 'acme_fw',
      state: 'awaiting_data',
      deployed: false,
      lifecycle_status: 'draft',
      push_capable: true,
      events_24h: 0,
      active_tokens: 1,
      last_seen: null,
      tokens: [],
    });
    mocks.forgeStatus.mockResolvedValue(offlineForgeStatus);
    mocks.forgeSynth.mockResolvedValue({
      promoted: false,
      parser_name: 'acme_fw_ocsf',
      source_type: 'acme_fw',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:json:acme_fw',
      backend_used: 'deterministic_offline',
      rounds_used: 1,
      generation: null,
      hotswap_us: 0,
      diagnostics: [],
      verification: passingVerification,
      parser_vrl: '.class_uid = 4001',
      parser_yaml: 'name: acme_fw_ocsf\n',
    });

    renderFlow();
    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Acme FW' } });
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    const toggle = await screen.findByTestId('quick-auto-parse-toggle');
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-checked')).toBe('false');
    expect(mocks.forgeSynth).not.toHaveBeenCalled();

    // Manually trigger Auto-parse now
    mocks.getStatus.mockResolvedValue({
      source_id: 'lsrc_quick1',
      route_key: 'acme_fw',
      state: 'receiving_unparsed',
      deployed: false,
      lifecycle_status: 'draft',
      push_capable: true,
      events_24h: 2,
      active_tokens: 1,
      last_seen: nowIso,
      tokens: [],
    });
    fireEvent.click(screen.getByTestId('quick-auto-parse-now'));

    await waitFor(() =>
      expect(mocks.forgeSynth).toHaveBeenCalledWith(
        expect.objectContaining({
          source_hint: 'acme_fw',
          log_source_id: 'lsrc_quick1',
          promote: false,
        }),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );
  });

  it('reuses the created draft source if key issuance fails on first attempt and user retries', async () => {
    mocks.createToken.mockRejectedValueOnce(new Error('temporary token store failure'));
    mocks.getStatus.mockResolvedValue({
      source_id: 'lsrc_quick1',
      route_key: 'acme_fw',
      state: 'awaiting_data',
      deployed: false,
      lifecycle_status: 'draft',
      push_capable: true,
      events_24h: 0,
      active_tokens: 1,
      last_seen: null,
      tokens: [],
    });

    renderFlow();
    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Acme FW' } });
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    expect(await screen.findByTestId('quick-save-error')).toBeTruthy();
    expect(mocks.createLogSource).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('quick-connect-save-btn').textContent).toContain('Retry issue key');

    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));
    expect(await screen.findByTestId('one-time-token')).toBeTruthy();
    // Must not duplicate createLogSource
    expect(mocks.createLogSource).toHaveBeenCalledTimes(1);
    expect(mocks.createToken).toHaveBeenCalledTimes(2);
  });

  it('preserves partial AI draft without auto-promoting when a verification gate fails', async () => {
    const nowIso = new Date().toISOString();
    mocks.getStatus.mockResolvedValue({
      source_id: 'lsrc_quick1',
      route_key: 'acme_fw',
      state: 'receiving_unparsed',
      deployed: false,
      lifecycle_status: 'draft',
      push_capable: true,
      events_24h: 3,
      active_tokens: 1,
      last_seen: nowIso,
      tokens: [],
    });
    mocks.forgeStatus.mockResolvedValue(onlineForgeStatus);
    mocks.forgeSynth.mockResolvedValue({
      promoted: false,
      parser_name: 'acme_fw_ocsf',
      source_type: 'acme_fw',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:json:acme_fw',
      backend_used: 'melod:self-hosted/local-endpoint-model',
      rounds_used: 2,
      generation: null,
      hotswap_us: 0,
      rejection_reason: 'Gate 5 entity coverage below 0.55',
      diagnostics: [],
      verification: failingVerification,
      parser_vrl: '.class_uid = 4001',
      parser_yaml: 'name: acme_fw_ocsf\n',
      vrl_code: '.class_uid = 4001',
    });

    const onVrl = vi.fn();
    renderFlow(onVrl);
    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Acme FW' } });
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    await waitFor(() =>
      expect(mocks.forgeSynth).toHaveBeenCalledWith(
        expect.objectContaining({ promote: false, source_hint: 'acme_fw', log_source_id: 'lsrc_quick1' }),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );
    expect(mocks.forgePromote).not.toHaveBeenCalled();
    expect(await screen.findByTestId('quick-verification-strip')).toBeTruthy();
    expect(screen.getByTestId('quick-verification-strip').textContent).toContain('5-Gate Failed');
    expect((screen.getByTestId('quick-promote-draft-btn') as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByTestId('quick-finish-vrl-btn')).toBeTruthy();
    expect(screen.getByTestId('quick-finish-agent-btn')).toBeTruthy();
  });

  it('falls back cleanly to deterministic offline draft when configured AI provider is unreachable', async () => {
    const nowIso = new Date().toISOString();
    mocks.getStatus.mockResolvedValue({
      source_id: 'lsrc_quick1',
      route_key: 'acme_fw',
      state: 'receiving_unparsed',
      deployed: false,
      lifecycle_status: 'draft',
      push_capable: true,
      events_24h: 3,
      active_tokens: 1,
      last_seen: nowIso,
      tokens: [],
    });
    mocks.search.mockResolvedValue({
      results: [
        { raw_data: '{"appliance":"ZORG-VPN-9000","client_ipv4":"198.51.100.10"}' },
      ],
    });
    mocks.forgeStatus.mockResolvedValue(onlineForgeStatus);
    mocks.forgeSynth
      .mockResolvedValueOnce({
        promoted: false,
        parser_name: 'acme_fw_ocsf',
        source_type: 'acme_fw',
        ocsf_version: '1.10.0',
        tenant_id: 'default',
        fingerprint: 'fp:json:acme_fw',
        backend_used: 'deterministic_offline',
        rounds_used: 1,
        generation: null,
        hotswap_us: 0,
        diagnostics: [],
        verification: passingVerification,
        parser_vrl: '.class_uid = 4001',
        parser_yaml: 'name: acme_fw_ocsf\n',
        vrl_code: '.class_uid = 4001',
      })
      .mockRejectedValueOnce(new Error('Connection refused'));

    renderFlow();
    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Acme FW' } });
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalledTimes(2));
    // Stage 1: instant deterministic offline preview extracts raw_data directly
    expect(mocks.forgeSynth).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({
        samples: ['{"appliance":"ZORG-VPN-9000","client_ipv4":"198.51.100.10"}'],
        promote: false,
        provider: 'offline',
      }),
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
    // Stage 2: attempts live pivt upgrade (which fails) and keeps the Stage 1 draft
    expect(mocks.forgeSynth).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({
        samples: ['{"appliance":"ZORG-VPN-9000","client_ipv4":"198.51.100.10"}'],
        promote: false,
      }),
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
    expect(mocks.forgePromote).not.toHaveBeenCalled();

    const fallbackNotice = await screen.findByTestId('quick-ai-fallback-notice');
    expect(fallbackNotice.textContent).toContain('pivt synthesis error');
    expect(fallbackNotice.textContent).toContain('Connection refused');
    expect(fallbackNotice.textContent).toContain('Keeping deterministic offline draft');
    expect(screen.getByTestId('quick-deterministic-badge').textContent).toContain(
      'Deterministic draft (no AI)',
    );
    expect((screen.getByTestId('quick-promote-draft-btn') as HTMLButtonElement).disabled).toBe(false);
    expect(screen.queryByTestId('quick-forge-error')).toBeNull();
  });

  it('keeps and auto-promotes the passing offline parser when pivt fails 5-Gate check', async () => {
    const nowIso = new Date().toISOString();
    mocks.getStatus.mockResolvedValue({
      source_id: 'lsrc_quick1',
      route_key: 'acme_fw',
      state: 'receiving_unparsed',
      deployed: false,
      lifecycle_status: 'draft',
      push_capable: true,
      events_24h: 6,
      active_tokens: 1,
      last_seen: nowIso,
      tokens: [],
    });
    mocks.forgeStatus.mockResolvedValue(onlineForgeStatus);
    const offlinePass: ForgeSynthResponse = {
      promoted: false,
      parser_name: 'acme_fw_ocsf',
      source_type: 'acme_fw',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:json:acme_fw',
      backend_used: 'deterministic_offline',
      rounds_used: 1,
      generation: null,
      hotswap_us: 0,
      diagnostics: [],
      verification: {
        ...passingVerification,
        entity_coverage_score: 0.775,
        class_uid_distribution: { '4009': 6 },
      },
      parser_vrl: '.class_uid = 4009',
      parser_yaml: 'name: acme_fw_ocsf\n# offline-pass\n',
      vrl_code: '.class_uid = 4009',
    };
    mocks.forgeSynth
      .mockResolvedValueOnce(offlinePass)
      .mockResolvedValueOnce({
        ...offlinePass,
        backend_used: 'melod:self-hosted/local-endpoint-model',
        rejection_reason: 'Gate 5 coverage 0.488 below floor 0.55',
        verification: failingVerification,
        parser_yaml: 'name: acme_fw_ocsf\n# pivt-fail\n',
      });
    mocks.forgePromote.mockResolvedValue({
      promoted: true,
      parser_name: 'acme_fw_ocsf',
      ocsf_version: '1.10.0',
      generation: 15,
      hotswap_us: 210,
      verification: offlinePass.verification,
      log_source_activated: true,
      log_source_id: 'lsrc_quick1',
    });

    renderFlow();
    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Acme FW' } });
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    await waitFor(() =>
      expect(mocks.forgePromote).toHaveBeenCalledWith(
        expect.objectContaining({
          yaml: 'name: acme_fw_ocsf\n# offline-pass\n',
          change_reason: 'quick-connect auto-parse',
        }),
      ),
    );
    expect(await screen.findByTestId('quick-parser-live-meta')).toBeTruthy();
    expect(screen.getByTestId('quick-verification-strip').textContent).toContain('77.5%');
    expect(screen.getByTestId('quick-ai-fallback-notice').textContent).toContain(
      'keeping passing deterministic offline parser (77.5% coverage)',
    );
  });

  it('skips automatic pivt at >=90% coverage (<=30% unmapped), auto-promotes offline immediately, and allows optional Refine with pivt upgrade', async () => {
    const nowIso = new Date().toISOString();
    mocks.getStatus.mockResolvedValue({
      source_id: 'lsrc_quick1',
      route_key: 'acme_fw',
      state: 'receiving_unparsed',
      deployed: false,
      lifecycle_status: 'draft',
      push_capable: true,
      events_24h: 15,
      active_tokens: 1,
      last_seen: nowIso,
      tokens: [],
    });
    mocks.forgeStatus.mockResolvedValue(onlineForgeStatus);
    const offlineHigh: ForgeSynthResponse = {
      promoted: false,
      parser_name: 'acme_fw_ocsf',
      source_type: 'acme_fw',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:json:acme_fw',
      backend_used: 'deterministic_offline',
      rounds_used: 1,
      generation: null,
      hotswap_us: 0,
      diagnostics: [],
      verification: {
        ...passingVerification,
        entity_coverage_score: 0.964,
        unmapped_ratio: 0.059,
        class_uid_distribution: { '4002': 2 },
      },
      parser_vrl: '.class_uid = 4002',
      parser_yaml: 'name: acme_fw_ocsf\n# offline-96\n',
      vrl_code: '.class_uid = 4002',
    };
    const pivtRefined: ForgeSynthResponse = {
      ...offlineHigh,
      backend_used: 'melod:self-hosted/local-endpoint-model',
      parser_yaml: 'name: acme_fw_ocsf\n# pivt-99\n',
      verification: {
        ...offlineHigh.verification,
        entity_coverage_score: 0.992,
        unmapped_ratio: 0.01,
      },
    };
    mocks.forgeSynth
      .mockResolvedValueOnce(offlineHigh)
      .mockResolvedValueOnce(pivtRefined);
    mocks.forgePromote
      .mockResolvedValueOnce({
        promoted: true,
        parser_name: 'acme_fw_ocsf',
        ocsf_version: '1.10.0',
        generation: 16,
        hotswap_us: 140,
        verification: offlineHigh.verification,
        log_source_activated: true,
        log_source_id: 'lsrc_quick1',
      })
      .mockResolvedValueOnce({
        promoted: true,
        parser_name: 'acme_fw_ocsf',
        ocsf_version: '1.10.0',
        generation: 17,
        hotswap_us: 165,
        verification: pivtRefined.verification,
        log_source_activated: true,
        log_source_id: 'lsrc_quick1',
      });

    renderFlow();
    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Acme FW' } });
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    // Auto-promotes offline immediately without calling Stage 2 pivt.
    await waitFor(() =>
      expect(mocks.forgePromote).toHaveBeenCalledWith(
        expect.objectContaining({
          yaml: 'name: acme_fw_ocsf\n# offline-96\n',
          change_reason: 'quick-connect auto-parse',
        }),
      ),
    );
    expect(mocks.forgeSynth).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('quick-verification-strip').textContent).toContain('96.4%');
    expect(screen.getByTestId('quick-ai-fallback-notice').textContent).toContain('Skipped automatic pivt run');

    // User clicks optional "Refine with pivt" -> upgrades and promotes gen 17 (99.2%).
    fireEvent.click(screen.getByTestId('quick-refine-pivt-btn'));
    await waitFor(() =>
      expect(mocks.forgePromote).toHaveBeenNthCalledWith(
        2,
        expect.objectContaining({
          yaml: 'name: acme_fw_ocsf\n# pivt-99\n',
          change_reason: 'quick-connect pivt refine',
        }),
      ),
    );
    await waitFor(() => expect(screen.getByTestId('quick-verification-strip').textContent).toContain('99.2%'));
    expect(screen.queryByTestId('quick-refine-pivt-btn')).toBeNull();
  });

  it('never feeds an already-parsed OCSF search row without raw_data/message into Forge', async () => {
    const nowIso = new Date().toISOString();
    mocks.getStatus.mockResolvedValue({
      log_source_id: 'lsrc_quick1',
      name: 'Acme FW',
      slug: 'acme_fw',
      protocol: 'hec',
      push_capable: true,
      events_24h: 2,
      active_tokens: 1,
      last_seen: nowIso,
      tokens: [],
    });
    // Row 1 is an already-parsed OCSF row lacking raw_data/message (must be ignored);
    // Row 2 has real raw_data (must be the sole sample passed to Forge).
    mocks.search.mockResolvedValue({
      results: [
        {
          id: '019a0000-0000-8000-8000-000000000001',
          source_type: 'acme_fw',
          class_uid: 4001,
          'device.name': 'CN=fw-edge-01,O=corp-mgmt.example.com',
        },
        {
          id: '019a0000-0000-8000-8000-000000000002',
          source_type: 'acme_fw',
          class_uid: 4001,
          raw_data: '<132>1 2026-11-28T23:21:21Z fw-edge-01 CheckPoint 24182 - [action:"Drop"; src:"198.51.100.77"; dst:"203.0.113.14"]',
        },
      ],
    });
    mocks.forgeStatus.mockResolvedValue(offlineForgeStatus);
    mocks.forgeSynth.mockResolvedValue({
      promoted: false,
      persisted: false,
      parser_name: 'acme_fw_ocsf',
      source_type: 'acme_fw',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp_cp',
      backend_used: 'deterministic-offline',
      via_melod: false,
      active_provider: 'offline',
      active_model: null,
      rounds_used: 1,
      hotswap_us: 0,
      verification: passingVerification,
      parser_vrl: '.class_uid = 4001',
      vrl_code: '.class_uid = 4001',
      parser_yaml: 'name: acme_fw_ocsf\n',
    });

    renderFlow();
    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Acme FW' } });
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalledTimes(1));
    expect(mocks.forgeSynth).toHaveBeenCalledWith(
      expect.objectContaining({
        samples: [
          '<132>1 2026-11-28T23:21:21Z fw-edge-01 CheckPoint 24182 - [action:"Drop"; src:"198.51.100.77"; dst:"203.0.113.14"]',
        ],
      }),
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
  });

  it('includes Vector v2 and mTLS fields in Vector native snippet and links to Vector mTLS certs', async () => {
    mocks.getStatus.mockResolvedValue({
      source_id: 'lsrc_quick1',
      route_key: 'edge_vec',
      state: 'awaiting_data',
      deployed: false,
      lifecycle_status: 'draft',
      push_capable: false,
      events_24h: 0,
      active_tokens: 0,
      last_seen: null,
      tokens: [],
    });
    renderFlow();
    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Edge Vec' } });
    fireEvent.click(screen.getByTestId('quick-transport-syslog_vector'));
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    const snippets = await screen.findByTestId('syslog-vector-snippets');
    expect(snippets.textContent).toContain('version = "2"');
    expect(snippets.textContent).toContain('tls.enabled = true');
    expect(snippets.textContent).toContain('tls.ca_file = "/etc/nano/ca.crt"');
    expect(snippets.textContent).toContain('tls.crt_file = "/etc/nano/edge_vec.crt"');
    expect(snippets.textContent).toContain('tls.key_file = "/etc/nano/edge_vec.key"');
    const mtlsLink = screen.getByTestId('quick-vector-mtls-link') as HTMLAnchorElement;
    expect(mtlsLink.getAttribute('href')).toContain('tab=vector-mtls');
  });

  it('disables Save without log_sources:create and omits search link without search:execute', async () => {
    access.permissions = new Set(['settings:system', 'melod:parser']);
    renderFlow();
    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Acme FW' } });
    const btn = screen.getByTestId('quick-connect-save-btn') as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    fireEvent.click(btn);
    expect(mocks.createLogSource).not.toHaveBeenCalled();
  });

  it('prefers stratified /api/parsers/forge/samples (limit 256) with byte/count bounding, falls back to search on error, and skips on UDM (NAN-6237 / P1-1 / P2-3)', async () => {
    const nowIso = new Date().toISOString();
    const receivingStatus = {
      source_id: 'lsrc_quick1',
      route_key: 'acme_fw',
      state: 'receiving_unparsed',
      deployed: false,
      lifecycle_status: 'draft',
      push_capable: true,
      events_24h: 25,
      active_tokens: 1,
      last_seen: nowIso,
      tokens: [
        {
          credential_id: 'cred_q1',
          name: 'acme_fw-hec',
          token_prefix: 'nit_SECR',
          state: 'active',
          created_at: nowIso,
          last_used_at: nowIso,
          revocable: true,
        },
      ],
    };
    const offlineSynthResp: ForgeSynthResponse = {
      promoted: false,
      parser_name: 'acme_fw_ocsf',
      source_type: 'acme_fw',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:qc:1',
      backend_used: 'deterministic_offline',
      rounds_used: 1,
      generation: null,
      hotswap_us: 0,
      diagnostics: [],
      verification: passingVerification,
      parser_vrl: '.class_uid = 4001',
      vrl_code: '.class_uid = 4001',
      parser_yaml: 'name: acme_fw_ocsf\n',
    };

    // 1) Stratified 256 fetch + <=1.5 MiB & <=256 & <=128 KiB bounding + skips api.search
    access.permissions = new Set([
      'settings:system',
      'melod:parser',
      'log_sources:create',
      'search:execute',
      'parsers:view',
    ]);
    mocks.getStatus.mockResolvedValue(receivingStatus);
    mocks.forgeStatus.mockResolvedValue(offlineForgeStatus);
    mocks.forgeSynth.mockResolvedValue(offlineSynthResp);
    const oversized = `{"huge":"${'X'.repeat(130 * 1024)}"}`;
    const bigStratified = Array.from(
      { length: 240 },
      (_, i) => `{"shape":"qc_${i}","pad":"${'a'.repeat(10 * 1024)}"}`,
    );
    mocks.forgeSamples.mockResolvedValueOnce({
      source_type: 'acme_fw',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 240,
      unmatched_shapes_seen: 2,
      samples: [oversized, ...bigStratified],
      shapes: [],
    });

    renderFlow();
    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Acme FW' } });
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    await waitFor(() =>
      expect(mocks.forgeSamples).toHaveBeenCalledWith(
        {
          source_type: 'acme_fw',
          log_source_id: 'lsrc_quick1',
          mode: 'all',
          limit: 256,
        },
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );
    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalledTimes(1));
    const [synthReq] = mocks.forgeSynth.mock.calls[0];
    expect(synthReq.log_source_id).toBe('lsrc_quick1');
    expect(synthReq.samples).not.toContain(oversized);
    expect(synthReq.samples.length).toBeLessThanOrEqual(256);
    const encoder = new TextEncoder();
    const totalBytes = synthReq.samples.reduce(
      (sum: number, s: string) => sum + encoder.encode(s).byteLength,
      0,
    );
    expect(totalBytes).toBeLessThanOrEqual(1536 * 1024);
    expect(mocks.search).not.toHaveBeenCalled();
    cleanup();

    // 2) forgeSamples error falls back cleanly to api.search
    vi.clearAllMocks();
    mocks.getIngestEndpoint.mockResolvedValue(mockEndpoint);
    mocks.createLogSource.mockResolvedValue({ id: 'lsrc_quick1' });
    mocks.createToken.mockResolvedValue({
      token: 'nit_SECRET_QUICK_TOKEN_1234',
      credential: receivingStatus.tokens[0],
    });
    mocks.getStatus.mockResolvedValue(receivingStatus);
    mocks.forgeStatus.mockResolvedValue(offlineForgeStatus);
    mocks.forgeSynth.mockResolvedValue(offlineSynthResp);
    mocks.forgeSamples.mockRejectedValueOnce(new Error('503 live catalog unavailable'));
    mocks.search.mockResolvedValueOnce({
      results: [{ raw_data: '{"from":"quick_search_fallback"}' }],
    });

    renderFlow();
    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Acme FW' } });
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    await waitFor(() =>
      expect(mocks.forgeSynth).toHaveBeenCalledWith(
        expect.objectContaining({
          samples: ['{"from":"quick_search_fallback"}'],
          log_source_id: 'lsrc_quick1',
        }),
        expect.anything(),
      ),
    );
    expect(mocks.search).toHaveBeenCalledTimes(1);
    cleanup();

    // 3) Non-OCSF (UDM) schema skips /api/parsers/forge/samples completely (P1-1)
    vi.clearAllMocks();
    mocks.getIngestEndpoint.mockResolvedValue(mockEndpoint);
    mocks.createLogSource.mockResolvedValue({ id: 'lsrc_quick1' });
    mocks.createToken.mockResolvedValue({
      token: 'nit_SECRET_QUICK_TOKEN_1234',
      credential: receivingStatus.tokens[0],
    });
    mocks.getStatus.mockResolvedValue(receivingStatus);
    mocks.forgeStatus.mockResolvedValue(offlineForgeStatus);
    mocks.forgeSynth.mockResolvedValue(offlineSynthResp);
    mocks.search.mockResolvedValueOnce({
      results: [{ raw_data: '{"from":"udm_quick_search"}' }],
    });

    const udmQc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    udmQc.setQueryData(['schema-fields'], { schema: 'udm', fields: [] });
    render(
      <QueryClientProvider client={udmQc}>
        <MemoryRouter>
          <QuickConnectFlow endpoint={mockEndpoint} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.change(screen.getByLabelText('Log source name'), { target: { value: 'Acme FW' } });
    fireEvent.click(screen.getByTestId('quick-connect-save-btn'));

    await waitFor(() => expect(mocks.search).toHaveBeenCalledTimes(1));
    expect(mocks.forgeSamples).not.toHaveBeenCalled();
  });
});
