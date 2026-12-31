// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { StrictMode } from 'react';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest';
import {
  ParsersForgeApi,
  formatForgeProviderSummary,
  type ForgeProfileResponse,
  type ForgeRepairResponse,
  type ForgeStatusResponse,
  type ForgeSynthResponse,
  type ForgeValidateResponse,
  type ForgeVerificationReport,
} from '@/lib/api/parsers-forge';

const parsersForge = vi.hoisted(() => ({
  status: vi.fn(),
  samples: vi.fn(),
  profile: vi.fn(),
  synth: vi.fn(),
  validate: vi.fn(),
  repair: vi.fn(),
  promote: vi.fn(),
  revisions: vi.fn(),
  rollback: vi.fn(),
  updateStatus: vi.fn(),
  deleteParser: vi.fn(),
  listProfiles: vi.fn(),
  syncProfiles: vi.fn(),
}));
const search = vi.hoisted(() => vi.fn());
const toast = vi.hoisted(() => vi.fn());
const perms = vi.hoisted(() => ({ list: ['parsers:view', 'parsers:create', 'parsers:edit'] as string[], airGap: false }));

vi.mock('@/lib/api', () => ({ api: { parsersForge, search } }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));
vi.mock('@/hooks/use-air-gap', () => ({ useAirGap: () => perms.airGap }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: (p: string) => perms.list.includes(p) }),
}));

import { OcsfForgePanel } from './OcsfForgePanel';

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
  compile_us: 320,
  entity_coverage_score: 0.88,
  unmapped_ratio: 0.04,
  class_uid_distribution: { '4001': 2 },
  errors: [],
  warnings: [],
  counterexample_diff: '',
};

const baseStatus: ForgeStatusResponse = {
  mode: 'ingest_proxy',
  active_backend: 'melod-gateway',
  via_melod: true,
  active_provider: 'self-hosted',
  active_model: 'local-endpoint-model',
  ocsf_version: '1.10.0',
  auto_parsers_dir: '/var/lib/nanostore/auto_parsers',
  registry_generation: 4,
  total_parsers_loaded: 68,
  quarantined_fingerprints: 2,
  quarantined_events: 145,
  quarantined_entries: [
    {
      fingerprint: 'fp:json:acme_fw:v1',
      tenant_id: 'default',
      event_count: 120,
      source_hint: 'acme_fw',
      sample_lines: ['{"ts":"2026-11-27T00:00:00Z","src":"10.0.0.1","dst":"198.51.100.2","act":"deny"}'],
    },
  ],
  auto_forged_parsers: [
    {
      parser_name: 'conduit_proxy_ocsf',
      source_type: 'conduit_proxy',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprints: ['fp:json:conduit:v1'],
      backend_used: 'melod:self-hosted/local-endpoint-model',
      revision: 1,
      updated_at_ms: 1764201600000,
      yaml_bytes: 2048,
      persisted_path: '/var/lib/nanostore/auto_parsers/conduit_proxy_ocsf/parser.yaml',
    },
  ],
  drift_telemetry: [
    {
      parser_name: 'conduit_proxy_ocsf',
      auto_forged: true,
      total_events: 500,
      base_event_fallbacks: 120,
      unmapped_key_spike_events: 180,
      fallback_ratio: 0.24,
      unmapped_spike_ratio: 0.36,
      baseline_initialized: true,
      baseline_unmapped_keys: [],
      novel_unmapped_keys: ['edge_region', 'tls_ja4'],
      unmapped_key_spike_samples: ['{"edge_region":"iad","tls_ja4":"t13d1516h2"}'],
    },
  ],
};

function renderPanel(props: React.ComponentProps<typeof OcsfForgePanel> = {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <OcsfForgePanel {...props} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeAll(() => {
  // jsdom lacks matchMedia (used by DetailSheet via useIsMobile).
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
  perms.list = ['parsers:view', 'parsers:create', 'parsers:edit'];
  search.mockResolvedValue({ results: [], total_count: 0, execution_time_ms: 1, fields: [] });
});

afterEach(cleanup);

function openMoreMenu() {
  const trigger = screen.getByTestId('forge-more-actions');
  fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false });
  fireEvent.keyDown(trigger, { key: 'ArrowDown' });
}

test('renders active meloD provider/model, quarantine counts, drift telemetry, and compacts raw model paths (UI-019)', async () => {
  parsersForge.status.mockResolvedValue({
    ...baseStatus,
    active_model: 'accounts/fireworks/models/local-endpoint-model',
    fallback_model: 'publishers/google/models/gemini-2.5-flash',
  });
  renderPanel();

  const badge = await screen.findByTestId('forge-active-provider');
  expect(badge.textContent).toContain('pivt routing');
  expect(badge.textContent).toContain('self-hosted / local-endpoint-model');
  expect(badge.textContent).not.toContain('accounts/fireworks/models/');

  const kpis = screen.getByTestId('forge-kpi-grid');
  expect(kpis.textContent).toContain('145 events held');
  expect(kpis.textContent).toContain('68 total');
  expect(kpis.textContent).not.toContain('publishers/google/models/');
  expect(screen.queryByText(/5-Gate/i)).toBeNull();

  const quarantine = screen.getByTestId('forge-quarantine-table');
  expect(within(quarantine).getByText('fp:json:acme_fw:v1')).toBeTruthy();

  const drift = screen.getByTestId('forge-drift-section');
  expect(within(drift).getByText('conduit_proxy_ocsf')).toBeTruthy();
  expect(within(drift).getByText('edge_region')).toBeTruthy();
  expect(within(drift).getByText('tls_ja4')).toBeTruthy();
  expect(within(drift).getByRole('button', { name: 'Preview repair' })).toBeTruthy();
  expect(within(drift).queryByRole('button', { name: 'Dry Repair' })).toBeNull();
});

test('renders offline deterministic fallback cleanly when no AI provider is configured', async () => {
  parsersForge.status.mockResolvedValue({
    ...baseStatus,
    mode: 'in_process',
    via_melod: false,
    active_provider: null,
    active_model: null,
    active_backend: 'deterministic_offline',
    quarantined_entries: [],
    drift_telemetry: [],
    auto_forged_parsers: [],
  });
  renderPanel();

  const badge = await screen.findByTestId('forge-active-provider');
  expect(badge.textContent).toContain('Offline deterministic');
  expect(badge.textContent).toContain('deterministic_offline');
});

test('renders Included pivt (AI) badge without leaking raw nano_included provider/model identifiers', async () => {
  expect(
    formatForgeProviderSummary({
      via_melod: true,
      active_provider: 'nano_included',
      active_model: 'nano_included/auto',
      active_backend: 'melod-gateway',
    }),
  ).toEqual({
    modeLabel: 'Included pivt (AI)',
    detail: 'Search & etch',
    isOffline: false,
  });

  expect(
    formatForgeProviderSummary({
      via_melod: false,
      active_provider: null,
      active_model: 'nano_included/auto',
      active_backend: 'melod:nano_included/auto',
    }),
  ).toEqual({
    modeLabel: 'Included pivt (AI)',
    detail: 'Search & etch',
    isOffline: false,
  });

  expect(
    formatForgeProviderSummary({
      via_melod: true,
      active_provider: 'anthropic',
      active_model: 'claude-sonnet-4-5',
      active_backend: 'melod-gateway',
    }),
  ).toEqual({
    modeLabel: 'pivt routing',
    detail: 'anthropic / claude-sonnet-4-5',
    isOffline: false,
  });

  parsersForge.status.mockResolvedValue({
    ...baseStatus,
    via_melod: true,
    active_provider: 'nano_included',
    active_model: 'nano_included/auto',
    active_backend: 'melod-gateway',
  });
  renderPanel();

  const badge = await screen.findByTestId('forge-active-provider');
  expect(badge.textContent).toContain('Included pivt (AI)');
  expect(badge.textContent).toContain('Search & etch');
  expect(badge.textContent).not.toContain('nano_included');
  expect(badge.querySelector('svg')).toBeTruthy();
});

test('supports 1-click Load from quarantine -> More/Profile -> Build parser -> More/Run checks -> Publish (UI-019)', async () => {
  parsersForge.status.mockResolvedValue(baseStatus);
  const profileResp: ForgeProfileResponse = {
    ocsf_version: '1.10.0',
    profile: {
      envelope: 'none',
      format: { kind: 'json' },
      total_samples: 1,
      discriminator_path: null,
      discriminator_mutual_info: 0,
      sub_clusters: [
        {
          cluster_id: 'default',
          discriminator_value: null,
          sample_indices: [0],
          sample_count: 1,
          fields: {},
          candidate_classes: [{ class_uid: 4001, class_name: 'Network Activity', score: 0.92, rationale: 'src/dst IPs' }],
          representative_samples: [],
        },
      ],
      unwrapped_samples: [],
      raw_samples: [],
    },
  };
  const synthResp: ForgeSynthResponse = {
    promoted: false,
    parser_name: 'acme_fw_ocsf',
    source_type: 'acme_fw',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:json:acme_fw:v1',
    backend_used: 'melod:self-hosted/local-endpoint-model',
    rounds_used: 1,
    generation: 5,
    hotswap_us: 412,
    persisted_path: '/var/lib/nanostore/auto_parsers/acme_fw_ocsf/parser.yaml',
    rejection_reason: null,
    diagnostics: [],
    verification: passingVerification,
    parser_vrl: '.class_uid = 4001',
    parser_yaml: 'name: acme_fw_ocsf\nparser_vrl: |\n  .class_uid = 4001\n',
  };
  const validateResp: ForgeValidateResponse = {
    parser_name: 'acme_fw_ocsf',
    ocsf_version: '1.10.0',
    passed: true,
    golden_total: 2,
    golden_passed: 2,
    golden_failures: [],
    verification: passingVerification,
  };

  parsersForge.profile.mockResolvedValue(profileResp);
  parsersForge.synth.mockResolvedValue(synthResp);
  parsersForge.validate.mockResolvedValue(validateResp);

  renderPanel();
  fireEvent.click(await screen.findByRole('button', { name: 'Load in Forge' }));
  expect((screen.getByLabelText('Quarantined fingerprint') as HTMLInputElement).value).toBe('fp:json:acme_fw:v1');

  // Stage 1 shows Build parser as primary action; secondary actions live in More.
  expect(screen.getByRole('button', { name: 'Build parser' })).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Publish' })).toBeNull();

  openMoreMenu();
  fireEvent.click(await screen.findByRole('menuitem', { name: 'Profile samples' }));
  expect((await screen.findByTestId('forge-profile-result')).textContent).toContain('Network Activity (4001, 92.0%)');

  fireEvent.click(screen.getByRole('button', { name: 'Build parser' }));
  await waitFor(() =>
    expect(parsersForge.synth).toHaveBeenCalledWith(
      expect.objectContaining({
        source_hint: 'acme_fw',
        fingerprint: 'fp:json:acme_fw:v1',
        promote: false,
      }),
      expect.objectContaining({
        signal: expect.any(AbortSignal),
        onProgress: expect.any(Function),
      }),
    ),
  );
  expect(parsersForge.synth.mock.calls[0][0]).not.toHaveProperty('tenant_id');
  const synthEl = await screen.findByTestId('forge-synth-result');
  expect(synthEl.textContent).toContain('Checks passed');
  expect(synthEl.textContent).not.toContain('5-Gate');

  // Stage 2 swaps primary action to Publish.
  expect(screen.getByRole('button', { name: 'Publish' })).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Build parser' })).toBeNull();

  openMoreMenu();
  fireEvent.click(await screen.findByRole('menuitem', { name: 'Run checks' }));
  expect((await screen.findByTestId('forge-validate-result')).textContent).toContain('Checks passed');
  expect(screen.getByTestId('forge-validate-result').textContent).toContain('goldens 2/2');
});

test('drift repair surfaces golden regression block and keeps v1 live', async () => {
  parsersForge.status.mockResolvedValue(baseStatus);
  const repairResp: ForgeRepairResponse = {
    parser_name: 'conduit_proxy_ocsf',
    drift_detected: true,
    repair_attempted: true,
    promotion_allowed: false,
    promoted_v2: false,
    v1_kept_live: true,
    hotswap_us: 0,
    blocked_reason: 'Golden sample regression detected; v1 kept live.',
    golden_total: 3,
    golden_passed: 2,
    regression_errors: ['golden[1] expected class_uid=4002, got 0'],
    backend_used: 'deterministic',
  };
  parsersForge.repair.mockResolvedValue(repairResp);

  renderPanel();
  const driftSection = await screen.findByTestId('forge-drift-section');
  fireEvent.click(await within(driftSection).findByRole('button', { name: 'Repair & publish' }));

  await waitFor(() =>
    expect(parsersForge.repair).toHaveBeenCalledWith(
      expect.objectContaining({
        parser_name: 'conduit_proxy_ocsf',
        promote: true,
      }),
      expect.objectContaining({
        signal: expect.any(AbortSignal),
        onProgress: expect.any(Function),
      }),
    ),
  );
  expect(parsersForge.repair.mock.calls[0][0]).not.toHaveProperty('tenant_id');
  const result = await screen.findByTestId('forge-repair-result');
  expect(result.textContent).toContain('v1 kept live');
  expect(result.textContent).toContain('Golden sample regression detected');
  expect(result.textContent).toContain('golden[1] expected class_uid=4002');
});

test('disables Build parser and Publish controls when caller lacks parsers:create / parsers:edit', async () => {
  perms.list = ['parsers:view'];
  parsersForge.status.mockResolvedValue(baseStatus);
  renderPanel();

  await screen.findByTestId('forge-workbench');
  fireEvent.change(screen.getByLabelText('Raw log samples'), { target: { value: '{"msg":"hi"}' } });
  expect((screen.getByRole('button', { name: 'Build parser' }) as HTMLButtonElement).disabled).toBe(true);

  openMoreMenu();
  const profileItem = await screen.findByRole('menuitem', { name: 'Profile samples' });
  expect(profileItem.getAttribute('aria-disabled')).not.toBe('true');
  fireEvent.keyDown(profileItem, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByRole('menuitem', { name: 'Profile samples' })).toBeNull());

  fireEvent.change(screen.getByLabelText('Parser YAML'), { target: { value: 'name: x\n' } });
  expect((screen.getByRole('button', { name: 'Publish' }) as HTMLButtonElement).disabled).toBe(true);
});

test('never exposes a client tenant_id input and never serializes tenant_id in synth or repair payloads (P0-4)', async () => {
  parsersForge.status.mockResolvedValue(baseStatus);
  renderPanel();

  const workbench = await screen.findByTestId('forge-workbench');
  expect(within(workbench).queryByLabelText(/tenant/i)).toBeNull();
  expect(within(workbench).queryByPlaceholderText(/tenant/i)).toBeNull();

  const request = vi.fn().mockResolvedValue({});
  const client = new ParsersForgeApi(request);

  const untrustedSynth = {
    samples: ['{"msg":"ok"}'],
    source_hint: 'acme_fw',
    fingerprint: 'fp:1',
    promote: true,
    provider: 'offline',
    max_rounds: 3,
    tenant_id: 'other-tenant',
  };
  await client.synth(untrustedSynth as never);
  expect(request).toHaveBeenNthCalledWith(
    1,
    '/api/parsers/forge/synth',
    expect.objectContaining({ method: 'POST' }),
    { timeoutMs: 200_000 },
  );
  const synthBody = JSON.parse((request.mock.calls[0][1] as RequestInit).body as string) as Record<string, unknown>;
  expect(synthBody).toEqual({
    samples: ['{"msg":"ok"}'],
    source_hint: 'acme_fw',
    fingerprint: 'fp:1',
    promote: true,
    provider: 'offline',
    max_rounds: 3,
  });
  expect(synthBody).not.toHaveProperty('tenant_id');

  const untrustedRepair = {
    parser_name: 'conduit_proxy_ocsf',
    drifted_samples: ['{"edge_region":"iad"}'],
    promote: true,
    provider: null,
    tenant_id: 'other-tenant',
  };
  await client.repair(untrustedRepair as never);
  expect(request).toHaveBeenNthCalledWith(
    2,
    '/api/parsers/forge/repair',
    expect.objectContaining({ method: 'POST' }),
    { timeoutMs: 200_000 },
  );
  const repairBody = JSON.parse((request.mock.calls[1][1] as RequestInit).body as string) as Record<string, unknown>;
  expect(repairBody).toEqual({
    parser_name: 'conduit_proxy_ocsf',
    drifted_samples: ['{"edge_region":"iad"}'],
    promote: true,
    provider: null,
  });
  expect(repairBody).not.toHaveProperty('tenant_id');
});

test('promotes an edited yamlDraft directly via POST /promote without re-invoking /synth (NAN-6098)', async () => {
  parsersForge.status.mockResolvedValue(baseStatus);
  parsersForge.promote.mockResolvedValue({
    promoted: true,
    log_source_message: 'The log source is still a draft.',
    persisted: true,
    revision: 2,
    status: 'active',
    parser_name: 'acme_fw_ocsf',
    generation: 6,
    hotswap_us: 195,
    fanout_nodes: 2,
    promoted_nodes: 2,
    sync_complete: true,
    synced_nodes: ['http://ingest-1:18080', 'http://ingest-2:18080'],
    failed_nodes: [],
    verification: passingVerification,
  });

  renderPanel();
  await screen.findByTestId('forge-workbench');

  const editedYaml = 'name: acme_fw_ocsf\n# manual operator edit\nparser_vrl: |\n  .class_uid = 4001\n';
  fireEvent.change(screen.getByLabelText('Parser YAML'), { target: { value: editedYaml } });

  const publishBtn = screen.getByRole('button', { name: 'Publish' });
  fireEvent.click(publishBtn);

  await waitFor(() =>
    expect(parsersForge.promote).toHaveBeenCalledWith(
      expect.objectContaining({
        yaml: editedYaml,
      }),
    ),
  );
  expect(parsersForge.synth).not.toHaveBeenCalled();
  expect((await screen.findByTestId('forge-promote-result')).textContent).toContain('Direct promoted');
  expect(screen.getByTestId('forge-promote-result').textContent).toContain('synced 2/2');
  expect(toast).toHaveBeenCalledWith(
    expect.objectContaining({ description: expect.stringContaining('The log source is still a draft.') }),
  );
});

test('quarantine 1-click Forge button loads entry samples and synthesizes draft', async () => {
  parsersForge.status.mockResolvedValue(baseStatus);
  parsersForge.synth.mockResolvedValue({
    promoted: false,
    parser_name: 'acme_fw_ocsf',
    source_type: 'acme_fw',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:json:acme_fw:v1',
    backend_used: 'deterministic',
    rounds_used: 1,
    hotswap_us: 0,
    diagnostics: [],
    verification: passingVerification,
    parser_vrl: '.class_uid = 4001',
    parser_yaml: 'name: acme_fw_ocsf\nparser_vrl: ".class_uid = 4001"\n',
  });

  renderPanel();
  const quarantine = await screen.findByTestId('forge-quarantine-table');
  fireEvent.click(within(quarantine).getByRole('button', { name: 'Forge fp:json:acme_fw:v1' }));

  await waitFor(() =>
    expect(parsersForge.synth).toHaveBeenCalledWith(
      expect.objectContaining({
        fingerprint: 'fp:json:acme_fw:v1',
        source_hint: 'acme_fw',
        promote: false,
      }),
      expect.objectContaining({
        signal: expect.any(AbortSignal),
        onProgress: expect.any(Function),
      }),
    ),
  );
  expect((screen.getByLabelText('Quarantined fingerprint') as HTMLInputElement).value).toBe('fp:json:acme_fw:v1');
});

test('supports Revisions drawer rollback, Disable/Enable toggle, and Delete confirmation (NAN-6098)', async () => {
  parsersForge.status.mockResolvedValue({
    ...baseStatus,
    persisted_parsers: [
      {
        name: 'conduit_proxy_ocsf',
        parser_name: 'conduit_proxy_ocsf',
        tenant_id: 'default',
        current_revision: 2,
        status: 'active',
        fingerprint: 'fp:json:conduit:v1',
        source_hint: 'conduit_proxy',
        updated_by: 'admin-1',
        created_at: '2026-11-27T00:00:00Z',
        updated_at: '2026-11-27T01:00:00Z',
      },
    ],
  });
  parsersForge.revisions.mockResolvedValue({
    parser_name: 'conduit_proxy_ocsf',
    tenant_id: 'default',
    current_revision: 2,
    status: 'active',
    revisions: [
      {
        revision: 2,
        change_reason: 'drift repair',
        created_by: 'admin-1',
        created_at: '2026-11-27T01:00:00Z',
        yaml_body: 'name: conduit_proxy_ocsf\n# v2\nparser_vrl: ". = {}"\n',
      },
      {
        revision: 1,
        change_reason: 'forged via synth',
        created_by: 'admin-1',
        created_at: '2026-11-27T00:00:00Z',
        yaml_body: 'name: conduit_proxy_ocsf\n# v1\nparser_vrl: ". = {}"\n',
      },
    ],
  });
  parsersForge.rollback.mockResolvedValue({
    rolled_back: true,
    persisted: true,
    parser_name: 'conduit_proxy_ocsf',
    rolled_back_to_revision: 1,
    revision: 3,
    status: 'active',
    change_reason: 'rollback to v1',
    synced_nodes: ['http://ingest-1:18080'],
    failed_nodes: [],
    parser_yaml: 'name: conduit_proxy_ocsf\n# v1\nparser_vrl: ". = {}"\n',
  });
  parsersForge.updateStatus.mockResolvedValue({
    parser_name: 'conduit_proxy_ocsf',
    status: 'disabled',
    current_revision: 2,
    persisted: true,
    synced_nodes: ['http://ingest-1:18080'],
    failed_nodes: [],
  });
  parsersForge.deleteParser.mockResolvedValue({
    deleted: true,
    persisted: true,
    parser_name: 'conduit_proxy_ocsf',
    archived_revision: 4,
    previous_revision: 3,
    synced_nodes: ['http://ingest-1:18080'],
    failed_nodes: [],
  });

  renderPanel();
  const inv = await screen.findByTestId('forge-inventory-section');

  // 1. Open Revisions drawer and roll back to v1
  const revisionsBtn = await within(inv).findByRole('button', { name: 'Revisions' });
  fireEvent.click(revisionsBtn);
  const sheet = await screen.findByTestId('forge-revisions-sheet');
  const v1Row = await within(sheet).findByTestId('forge-revision-row-v1');
  fireEvent.click(within(v1Row).getByRole('button', { name: 'Rollback' }));
  await waitFor(() =>
    expect(parsersForge.rollback).toHaveBeenCalledWith('conduit_proxy_ocsf', { revision: 1 }),
  );
  // Close drawer so Radix Dialog restores accessibility tree for background table actions
  fireEvent.keyDown(sheet, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByTestId('forge-revisions-sheet')).toBeNull());

  // 2. Disable parser
  fireEvent.click(within(inv).getByRole('button', { name: 'Disable' }));
  await waitFor(() =>
    expect(parsersForge.updateStatus).toHaveBeenCalledWith('conduit_proxy_ocsf', { status: 'disabled' }),
  );

  // 3. Delete parser via ConfirmDialog
  fireEvent.click(within(inv).getByRole('button', { name: 'Delete conduit_proxy_ocsf' }));
  const confirmBtn = await screen.findByRole('button', { name: 'Delete Parser' });
  fireEvent.click(confirmBtn);
  await waitFor(() => expect(parsersForge.deleteParser).toHaveBeenCalledWith('conduit_proxy_ocsf'));
});

test('DriftPolicy badge stays Healthy on a single stray novel key below threshold', async () => {
  parsersForge.status.mockResolvedValue({
    ...baseStatus,
    drift_telemetry: [
      {
        parser_name: 'quiet_parser_ocsf',
        auto_forged: true,
        total_events: 300,
        base_event_fallbacks: 0,
        unmapped_key_spike_events: 2,
        fallback_ratio: 0.0,
        unmapped_spike_ratio: 0.007,
        baseline_initialized: true,
        baseline_unmapped_keys: [],
        novel_unmapped_keys: ['single_new_field'],
        unmapped_key_spike_samples: [],
      },
    ],
  });

  renderPanel();
  const badge = await screen.findByTestId('drift-badge-quiet_parser_ocsf');
  expect(badge.textContent).toBe('Healthy');
});

test('loading a different quarantined entry resets stale yamlDraft, validateResult, and promoteResult (NAN-6099)', async () => {
  parsersForge.status.mockResolvedValue({
    ...baseStatus,
    quarantined_entries: [
      {
        fingerprint: 'fp:json:acme_fw:v1',
        tenant_id: 'default',
        event_count: 120,
        source_hint: 'acme_fw',
        sample_lines: ['{"ts":"2026-11-27T00:00:00Z","src":"10.0.0.1","act":"deny"}'],
      },
      {
        fingerprint: 'fp:json:beta_vpn:v2',
        tenant_id: 'default',
        event_count: 42,
        source_hint: 'beta_vpn',
        sample_lines: ['{"ts":"2026-11-27T00:05:00Z","vpn_user":"alice","event":"connect"}'],
      },
    ],
  });
  parsersForge.validate.mockResolvedValue({
    parser_name: 'acme_fw_ocsf',
    ocsf_version: '1.10.0',
    passed: true,
    golden_total: 1,
    golden_passed: 1,
    golden_failures: [],
    verification: passingVerification,
  });
  parsersForge.promote.mockResolvedValue({
    promoted: true,
    persisted: true,
    revision: 1,
    status: 'active',
    parser_name: 'acme_fw_ocsf',
    generation: 5,
    hotswap_us: 120,
    verification: passingVerification,
  });

  renderPanel();
  const quarantine = await screen.findByTestId('forge-quarantine-table');
  const loadButtons = within(quarantine).getAllByRole('button', { name: 'Load in Forge' });
  expect(loadButtons).toHaveLength(2);

  // 1. Load entry 1, draft/validate/promote its parser YAML.
  fireEvent.click(loadButtons[0]);
  expect((screen.getByLabelText('Quarantined fingerprint') as HTMLInputElement).value).toBe('fp:json:acme_fw:v1');

  const acmeYaml = 'name: acme_fw_ocsf\nparser_vrl: ".class_uid = 4001"\n';
  fireEvent.change(screen.getByLabelText('Parser YAML'), { target: { value: acmeYaml } });
  // Auto-validation runs automatically after editing YAML!
  await screen.findByTestId('forge-validate-result');

  fireEvent.click(screen.getByRole('button', { name: 'Publish' }));
  await screen.findByTestId('forge-promote-result');
  expect(screen.getByRole('button', { name: 'Publish' })).toBeTruthy();

  // 2. Click "Load in Forge" on entry 2 — stale YAML and results MUST clear so entry 1's YAML cannot be published under entry 2.
  fireEvent.click(loadButtons[1]);
  expect((screen.getByLabelText('Quarantined fingerprint') as HTMLInputElement).value).toBe('fp:json:beta_vpn:v2');
  expect((screen.getByLabelText('Source hint') as HTMLInputElement).value).toBe('beta_vpn');
  expect((screen.getByLabelText('Parser YAML') as HTMLTextAreaElement).value).toBe('');
  expect(screen.queryByTestId('forge-validate-result')).toBeNull();
  expect(screen.queryByTestId('forge-promote-result')).toBeNull();
  expect(screen.queryByRole('button', { name: 'Publish' })).toBeNull();
  expect(screen.getByRole('button', { name: 'Build parser' })).toBeTruthy();
});

test('shows Agent handoff in More menu when a draft exists and serializes log_source_id on synth/promote (Wave 23 / UI-019)', async () => {
  parsersForge.status.mockResolvedValue(baseStatus);
  renderPanel();
  await screen.findByTestId('forge-workbench');

  openMoreMenu();
  expect(screen.queryByTestId('forge-agent-bundle-btn')).toBeNull();
  fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });

  fireEvent.change(screen.getByLabelText('Source hint'), { target: { value: 'acme_fw' } });
  fireEvent.change(screen.getByLabelText('Raw log samples'), {
    target: { value: '{"msg":"hi","token":"nit_SECRET_KEY_123456"}' },
  });
  fireEvent.change(screen.getByLabelText('Parser YAML'), {
    target: { value: 'name: acme_fw_ocsf\nparser_vrl: ".class_uid = 4001"\n' },
  });

  openMoreMenu();
  fireEvent.click(await screen.findByTestId('forge-agent-bundle-btn'));
  const sheet = await screen.findByTestId('forge-agent-bundle-sheet');
  const preview = within(sheet).getByTestId('forge-agent-bundle-preview');
  expect(preview.textContent).toContain('[REDACTED_NANO_TOKEN]');
  expect(preview.textContent).not.toContain('nit_SECRET_KEY_123456');

  const request = vi.fn().mockResolvedValue({});
  const client = new ParsersForgeApi(request);
  await client.synth({
    samples: ['{"msg":"ok"}'],
    source_hint: 'acme_fw',
    log_source_id: 'lsrc_123',
    promote: true,
  });
  await client.promote({
    yaml: 'name: acme_fw_ocsf\n',
    source_hint: 'acme_fw',
    log_source_id: 'lsrc_123',
  });
  const synthPayload = JSON.parse((request.mock.calls[0][1] as RequestInit).body as string) as Record<string, unknown>;
  const promotePayload = JSON.parse((request.mock.calls[1][1] as RequestInit).body as string) as Record<string, unknown>;
  expect(synthPayload.log_source_id).toBe('lsrc_123');
  expect(promotePayload.log_source_id).toBe('lsrc_123');
});

test('does not expose manual GitHub Forge Profiler profile sync controls in the UI', async () => {
  parsersForge.status.mockResolvedValue({ ...baseStatus, forge_profiles_loaded: 2 });

  renderPanel();
  expect(await screen.findByText(/etch: Auto-Parser/i)).toBeTruthy();
  expect(screen.queryByTestId('forge-profiles-trigger')).toBeNull();
  expect(screen.queryByRole('button', { name: /Sync Remote/ })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Reload Local' })).toBeNull();
});

test('scopeToSource hides fleet quarantine and unrelated parsers/drift while preserving InfoTip explainers (NAN-6185)', async () => {
  parsersForge.status.mockResolvedValue({
    ...baseStatus,
    auto_forged_parsers: [
      ...baseStatus.auto_forged_parsers,
      {
        parser_name: 'other_vendor_ocsf',
        source_type: 'other_vendor',
        ocsf_version: '1.10.0',
        tenant_id: 'default',
        fingerprints: ['fp:other:1'],
        backend_used: 'deterministic',
        revision: 1,
        updated_at_ms: 1764201600000,
        yaml_bytes: 512,
      },
    ],
    drift_telemetry: [
      ...baseStatus.drift_telemetry,
      {
        parser_name: 'other_vendor_ocsf',
        auto_forged: true,
        total_events: 400,
        base_event_fallbacks: 200,
        unmapped_key_spike_events: 100,
        fallback_ratio: 0.5,
        unmapped_spike_ratio: 0.25,
        baseline_initialized: true,
        baseline_unmapped_keys: [],
        novel_unmapped_keys: ['other_field'],
        unmapped_key_spike_samples: [],
      },
    ],
  });

  renderPanel({ scopeToSource: 'conduit_proxy', initialSourceHint: 'conduit_proxy' });

  const drift = await screen.findByTestId('forge-drift-section');
  expect(await within(drift).findByText('conduit_proxy_ocsf')).toBeTruthy();
  expect(drift.textContent).not.toContain('other_vendor_ocsf');
  // InfoTip buttons are present in the Live Schema-Drift Telemetry section
  expect(within(drift).getAllByRole('button', { name: /^About /i }).length).toBeGreaterThanOrEqual(5);

  // Fleet-wide quarantine table is hidden when scoped to a single log source
  expect(screen.queryByTestId('forge-quarantine-table')).toBeNull();

  const inventory = await screen.findByTestId('forge-inventory-section');
  expect(await within(inventory).findByText('conduit_proxy_ocsf')).toBeTruthy();
  expect(inventory.textContent).not.toContain('other_vendor_ocsf');
});

test('initialParser + initialRevision auto-opens Revisions drawer and expands the target revision YAML (NAN-6185)', async () => {
  parsersForge.status.mockResolvedValue(baseStatus);
  parsersForge.revisions.mockResolvedValue({
    parser_name: 'conduit_proxy_ocsf',
    current_revision: 2,
    status: 'active',
    revisions: [
      {
        revision: 2,
        yaml_body: 'name: conduit_proxy_ocsf\nparser_vrl: ".class_uid = 4002"\n',
        backend_used: 'deterministic',
        created_at: '2026-12-20T00:00:00Z',
        change_reason: 'Repaired drift',
      },
      {
        revision: 1,
        yaml_body: 'name: conduit_proxy_ocsf\nparser_vrl: ".class_uid = 4001"\n',
        backend_used: 'deterministic',
        created_at: '2026-12-19T00:00:00Z',
        change_reason: 'Initial forge',
      },
    ],
  });

  renderPanel({ initialParser: 'conduit_proxy_ocsf', initialRevision: 1 });

  const sheet = await screen.findByTestId('forge-revisions-sheet');
  await waitFor(() => {
    expect(parsersForge.revisions).toHaveBeenCalledWith('conduit_proxy_ocsf');
    expect(sheet.textContent).toContain('.class_uid = 4001');
  });
});

test('passes logSourceId to promote and invokes onPromoted only after a live promotion (NAN-6201)', async () => {
  parsersForge.status.mockResolvedValue(baseStatus);
  parsersForge.validate.mockResolvedValue({
    passed: true,
    parser_name: 'gcp_logging_ocsf',
    ocsf_version: '1.10.0',
    golden_total: 1,
    golden_passed: 1,
    golden_failures: [],
    verification: passingVerification,
  });
  parsersForge.promote
    .mockResolvedValueOnce({
      promoted: false,
      parser_name: 'gcp_logging_ocsf',
      hotswap_us: 0,
      rejection_reason: 'Gate-5 coverage below threshold',
      verification: passingVerification,
    })
    .mockResolvedValueOnce({
      promoted: true,
      persisted: true,
      revision: 2,
      status: 'active',
      parser_name: 'gcp_logging_ocsf',
      generation: 9,
      hotswap_us: 180,
      log_source_activated: true,
      log_source_id: 'lsrc_gcp_1',
      verification: passingVerification,
    });

  const onPromoted = vi.fn();
  renderPanel({
    logSourceId: 'lsrc_gcp_1',
    initialSourceHint: 'gcp_logging',
    scopeToSource: 'gcp_logging',
    onPromoted,
  });

  await screen.findByTestId('forge-workbench');
  fireEvent.change(screen.getByLabelText('Parser YAML'), {
    target: { value: 'name: gcp_logging_ocsf\nparser_vrl: ".class_uid = 6003"\n' },
  });

  const publishBtn = await screen.findByRole('button', { name: 'Publish' });

  // Rejected promote must NOT trigger onPromoted.
  fireEvent.click(publishBtn);
  await waitFor(() =>
    expect(parsersForge.promote).toHaveBeenCalledWith(
      expect.objectContaining({
        log_source_id: 'lsrc_gcp_1',
        source_hint: 'gcp_logging',
      }),
    ),
  );
  expect(onPromoted).not.toHaveBeenCalled();

  // Accepted promote triggers onPromoted cleanly.
  fireEvent.click(publishBtn);
  await waitFor(() => expect(onPromoted).toHaveBeenCalledTimes(1));
});

test('source-scoped OcsfForgePanel auto-loads stratified live shapes on mount and displays restrained summary strip (NAN-6207)', async () => {
  perms.list = ['parsers:view', 'parsers:create', 'parsers:edit'];
  parsersForge.status.mockResolvedValue(baseStatus);
  parsersForge.samples.mockResolvedValueOnce({
    source_type: 'gcp_logging',
    mode: 'all',
    source: 'live_catalog',
    total_shapes_seen: 14,
    unmatched_shapes_seen: 3,
    samples: [
      '2026/12/26 watchdog endpoint=Auth; success=true',
      '2026/12/26 watchdog endpoint=Billing; success=true',
    ],
    shapes: [],
  });

  renderPanel({
    logSourceId: 'lsrc_gcp_1',
    initialSourceHint: 'gcp_logging',
    scopeToSource: 'gcp_logging',
  });

  await waitFor(() => {
    const textarea = screen.getByLabelText('Raw log samples') as HTMLTextAreaElement;
    expect(textarea.value).toBe(
      '2026/12/26 watchdog endpoint=Auth; success=true\n2026/12/26 watchdog endpoint=Billing; success=true',
    );
  });

  expect(parsersForge.samples).toHaveBeenCalledWith(
    {
      source_type: 'gcp_logging',
      log_source_id: 'lsrc_gcp_1',
      mode: 'all',
      limit: 256,
    },
    expect.objectContaining({ signal: expect.any(AbortSignal) }),
  );
  const statusEl = screen.getByTestId('forge-samples-status');
  expect(statusEl.textContent).toBe('Loaded 14 shapes (3 unmatched)');
  expect(statusEl.className).toContain('tabular-nums');
  expect(statusEl.textContent).not.toContain('·');
  expect(statusEl.textContent).not.toContain('|');
});

test('source-scoped auto-load does NOT overwrite user typing while in flight (NAN-6204 / NAN-6207)', async () => {
  perms.list = ['parsers:view', 'parsers:create', 'parsers:edit'];
  parsersForge.status.mockResolvedValue(baseStatus);

  let resolveAuto!: (val: unknown) => void;
  let autoSignal: AbortSignal | undefined;
  parsersForge.samples.mockImplementationOnce(
    (_req: unknown, opts?: { signal?: AbortSignal }) => {
      autoSignal = opts?.signal;
      return new Promise((resolve) => {
        resolveAuto = resolve;
      });
    },
  );

  renderPanel({
    initialSourceHint: 'gcp_logging',
    scopeToSource: 'gcp_logging',
  });

  const textarea = (await screen.findByLabelText('Raw log samples')) as HTMLTextAreaElement;
  await waitFor(() => expect(parsersForge.samples).toHaveBeenCalledTimes(1));

  // User types their own sample before auto-load resolves -> aborts in-flight auto-load and re-enables Load button
  fireEvent.change(textarea, { target: { value: '{"user_pasted":true}' } });
  expect(textarea.value).toBe('{"user_pasted":true}');
  expect(autoSignal?.aborted).toBe(true);
  expect((screen.getByTestId('forge-load-live-shapes-btn') as HTMLButtonElement).disabled).toBe(false);

  resolveAuto({
    source_type: 'gcp_logging',
    mode: 'all',
    source: 'live_catalog',
    total_shapes_seen: 1,
    unmatched_shapes_seen: 0,
    samples: ['{"late_auto_loaded":true}'],
    shapes: [],
  });
  await Promise.resolve();
  await Promise.resolve();

  expect(textarea.value).toBe('{"user_pasted":true}');
});

test('shows additive indicator for existing active parser, passes merge_mode auto by default, and guards replace behind ConfirmDialog (NAN-6206)', async () => {
  parsersForge.status.mockResolvedValue(baseStatus);
  parsersForge.synth.mockResolvedValue({
    promoted: false,
    parser_name: 'conduit_proxy_ocsf',
    source_type: 'conduit_proxy',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:json:conduit:v2',
    backend_used: 'deterministic-offline',
    rounds_used: 1,
    hotswap_us: 0,
    diagnostics: [],
    verification: passingVerification,
    parser_vrl: '.class_uid = 4002',
    parser_yaml: 'name: conduit_proxy_ocsf\nparser_vrl: ".class_uid = 4002"\n',
    evolution_mode: 'additive',
    prior_revision: 1,
    branches_before: 2,
    branches_after: 4,
    branches_added: 2,
    fields_added: 5,
    golden_total: 4,
    golden_passed: 4,
  });

  renderPanel({
    scopeToSource: 'conduit_proxy',
    initialSourceHint: 'conduit_proxy',
    initialSamples: ['{"ts":"2026-12-26T00:00:00Z","event_type":"new_shape","src_ip":"10.0.0.1"}'],
  });

  // Inline additive indicator appears for existing active parser without middots.
  const indicator = await screen.findByTestId('forge-additive-indicator');
  expect(indicator.textContent).toContain('Additive update to v1');
  expect(indicator.textContent).toContain('Existing rules preserved');
  expect(indicator.textContent).not.toContain('·');

  // Primary Build parser sends merge_mode: 'auto' (additive) and surfaces evolution summary.
  fireEvent.click(screen.getByRole('button', { name: 'Build parser' }));
  await waitFor(() =>
    expect(parsersForge.synth).toHaveBeenCalledWith(
      expect.objectContaining({
        source_hint: 'conduit_proxy',
        promote: false,
        merge_mode: 'auto',
      }),
      expect.any(Object),
    ),
  );
  const summary = await screen.findByTestId('forge-additive-summary');
  expect(summary.textContent).toContain('Additive update from v1');
  expect(summary.textContent).toContain('+2 rules');
  expect(summary.textContent).toContain('+5 fields added');
  expect(summary.textContent).toContain('4/4 goldens passed');
  expect(toast).toHaveBeenCalledWith(
    expect.objectContaining({
      description: '+2 rules, +5 fields added, 4/4 goldens passed',
    }),
  );

  // "Rebuild from scratch (replace)" lives in More behind ConfirmDialog and sends merge_mode: 'replace'.
  openMoreMenu();
  const replaceItem = await screen.findByTestId('forge-replace-scratch-btn');
  fireEvent.click(replaceItem);
  const confirmBtn = await screen.findByRole('button', { name: 'Rebuild from scratch' });
  fireEvent.click(confirmBtn);
  await waitFor(() =>
    expect(parsersForge.synth).toHaveBeenLastCalledWith(
      expect.objectContaining({
        source_hint: 'conduit_proxy',
        promote: false,
        merge_mode: 'replace',
      }),
      expect.any(Object),
    ),
  );
});

test('matches logSourceId-linked unhinted parser, flags custom VRL without IR, and colors failed additive summary destructive (Fable R1 P2-3)', async () => {
  parsersForge.status.mockResolvedValue({
    ...baseStatus,
    auto_forged_parsers: [],
    persisted_parsers: [
      {
        name: 'auto_custom_forged_deadbeef_ocsf',
        parser_name: 'auto_custom_forged_deadbeef_ocsf',
        tenant_id: 'default',
        current_revision: 3,
        status: 'active',
        source_hint: null,
        log_source_id: 'lsrc_01hxyz00000000000000000001',
        has_ir: false,
        created_at: '2026-12-26T00:00:00Z',
        updated_at: '2026-12-26T00:00:00Z',
      },
    ],
  });
  parsersForge.synth.mockResolvedValue({
    promoted: false,
    parser_name: 'auto_custom_forged_deadbeef_ocsf',
    source_type: 'custom',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:custom:v4',
    backend_used: 'deterministic-offline',
    rounds_used: 1,
    hotswap_us: 0,
    diagnostics: [],
    verification: { ...passingVerification, passed: false },
    parser_vrl: '.class_uid = 4002',
    parser_yaml: 'name: auto_custom_forged_deadbeef_ocsf\nparser_vrl: ".class_uid = 4002"\n',
    evolution_mode: 'additive',
    prior_revision: 3,
    branches_before: 1,
    branches_after: 2,
    branches_added: 1,
    fields_added: 2,
    golden_total: 4,
    golden_passed: 3,
  });

  renderPanel({
    logSourceId: 'lsrc_01hxyz00000000000000000001',
    scopeToSource: 'unrelated_display_slug',
    initialSamples: ['{"ts":"2026-12-26T00:00:00Z","msg":"hello"}'],
  });

  // Unhinted `_forged_<hex>` parser linked via logSourceId is detected and displays custom VRL warning.
  const indicator = await screen.findByTestId('forge-additive-indicator');
  expect(indicator.textContent).toContain('Custom VRL parser');
  expect(indicator.textContent).toContain('v3');
  expect(indicator.textContent).toContain('rebuild from scratch (replace)');

  // Build parser returning a failed golden gate renders destructive tone (NOT text-success).
  fireEvent.click(screen.getByRole('button', { name: 'Build parser' }));
  const summary = await screen.findByTestId('forge-additive-summary');
  expect(summary.querySelector('.text-destructive')).not.toBeNull();
  expect(summary.querySelector('.text-success')).toBeNull();
});

test('Load live shapes mode selector toggles All shapes vs Unmatched & drifted and handles empty cleanly (NAN-6207)', async () => {
  perms.list = ['parsers:view', 'parsers:create', 'parsers:edit'];
  parsersForge.status.mockResolvedValue(baseStatus);
  parsersForge.samples
    // 1st call: mount auto-seed (mode: all)
    .mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 4,
      unmatched_shapes_seen: 0,
      samples: ['{"protoPayload":{"methodName":"storage.buckets.update"}}'],
      shapes: [],
    })
    // 2nd call: explicit Load live shapes in Unmatched & drifted mode -> 0 results
    .mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'unmatched',
      source: 'empty',
      total_shapes_seen: 4,
      unmatched_shapes_seen: 0,
      samples: [],
      shapes: [],
    })
    // 3rd call: switch back to All shapes -> loads fresh stratified shapes
    .mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'all',
      source: 'storage_fallback',
      total_shapes_seen: 6,
      unmatched_shapes_seen: 2,
      samples: [
        '{"protoPayload":{"methodName":"iam.roles.create"}}',
        '{"jsonPayload":{"nat":"flow"}}',
      ],
      shapes: [],
    });

  renderPanel({
    initialSourceHint: 'gcp_logging',
    scopeToSource: 'gcp_logging',
  });

  const textarea = (await screen.findByLabelText('Raw log samples')) as HTMLTextAreaElement;
  await waitFor(() =>
    expect(textarea.value).toBe('{"protoPayload":{"methodName":"storage.buckets.update"}}'),
  );
  expect(screen.getByTestId('forge-samples-status').textContent).toBe('Loaded 4 shapes');

  // Switch mode to Unmatched & drifted and click Load live shapes -> 0 results preserves existing samples
  fireEvent.click(screen.getByTestId('forge-sample-mode-unmatched'));
  fireEvent.click(screen.getByTestId('forge-load-live-shapes-btn'));
  await waitFor(() =>
    expect(screen.getByTestId('forge-samples-status').textContent).toContain(
      'No unmatched or drifted shapes found',
    ),
  );
  expect(parsersForge.samples).toHaveBeenNthCalledWith(
    2,
    expect.objectContaining({ source_type: 'gcp_logging', mode: 'unmatched', limit: 256 }),
    expect.any(Object),
  );
  expect(textarea.value).toBe('{"protoPayload":{"methodName":"storage.buckets.update"}}');
  expect(toast).toHaveBeenCalledWith(
    expect.objectContaining({ title: 'No unmatched shapes found' }),
  );

  // Switch back to All shapes and click Load live shapes -> populates stratified samples
  fireEvent.click(screen.getByTestId('forge-sample-mode-all'));
  fireEvent.click(screen.getByTestId('forge-load-live-shapes-btn'));
  await waitFor(() =>
    expect(textarea.value).toBe(
      '{"protoPayload":{"methodName":"iam.roles.create"}}\n{"jsonPayload":{"nat":"flow"}}',
    ),
  );
  expect(screen.getByTestId('forge-samples-status').textContent).toBe(
    'Loaded 6 shapes (2 unmatched)',
  );
});

test('fleet-wide OcsfForgePanel (!scopeToSource) does NOT auto-fetch and hides source sample loaders (NAN-6204 / NAN-6207)', async () => {
  perms.list = ['parsers:view', 'parsers:create', 'parsers:edit', 'search:execute'];
  parsersForge.status.mockResolvedValue(baseStatus);

  renderPanel();
  await screen.findByTestId('forge-workbench');

  expect(search).not.toHaveBeenCalled();
  expect(parsersForge.samples).not.toHaveBeenCalled();
  expect(screen.queryByTestId('forge-load-live-shapes-btn')).toBeNull();
  expect(screen.queryByTestId('forge-load-latest-btn')).toBeNull();
});

test('hides Load live shapes on UDM deployments while keeping Load latest (NAN-6204 / NAN-6207)', async () => {
  perms.list = ['parsers:view', 'parsers:create', 'parsers:edit', 'search:execute'];
  parsersForge.status.mockResolvedValue(baseStatus);
  search.mockResolvedValueOnce({
    results: [{ raw_data: '{"event":"USER_LOGIN"}' }],
    total_count: 1,
    execution_time_ms: 2,
    fields: [],
  });

  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(['schema-fields'], { schema: 'udm', fields: [] });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <OcsfForgePanel
          initialSourceHint="okta"
          scopeToSource="okta"
          searchField="source_type"
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );

  await screen.findByTestId('forge-workbench');
  expect(screen.queryByTestId('forge-load-live-shapes-btn')).toBeNull();
  expect(screen.getByTestId('forge-load-latest-btn')).toBeTruthy();

  await waitFor(() =>
    expect((screen.getByLabelText('Raw log samples') as HTMLTextAreaElement).value).toBe(
      '{"event":"USER_LOGIN"}',
    ),
  );
  // UDM auto-load must NOT send OCSF class_uid/parse_fallback predicate
  expect(search).toHaveBeenCalledTimes(1);
  expect(search.mock.calls[0][0].query).toBe('source_type="okta" | fields raw_data, message');
});

test('completes source-scoped auto-seed and re-enables Load live shapes under React StrictMode double-mount (P1-1)', async () => {
  perms.list = ['parsers:view', 'parsers:create', 'parsers:edit'];
  parsersForge.status.mockResolvedValue(baseStatus);
  parsersForge.samples.mockResolvedValue({
    source_type: 'gcp_logging',
    mode: 'all',
    source: 'live_catalog',
    total_shapes_seen: 3,
    unmatched_shapes_seen: 1,
    samples: ['2026/12/26 watchdog endpoint=StrictAuth; success=true'],
    shapes: [],
  });

  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <StrictMode>
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <OcsfForgePanel
            logSourceId="lsrc_strict_1"
            initialSourceHint="gcp_logging"
            scopeToSource="gcp_logging"
          />
        </MemoryRouter>
      </QueryClientProvider>
    </StrictMode>,
  );

  await waitFor(() =>
    expect((screen.getByLabelText('Raw log samples') as HTMLTextAreaElement).value).toBe(
      '2026/12/26 watchdog endpoint=StrictAuth; success=true',
    ),
  );
  // Load button MUST be re-enabled (never stuck disabled by StrictMode cleanup ordering)
  expect((screen.getByTestId('forge-load-live-shapes-btn') as HTMLButtonElement).disabled).toBe(false);
  expect(screen.getByTestId('forge-samples-status').textContent).toBe(
    'Loaded 3 shapes (1 unmatched)',
  );
});

test('typing into textarea aborts an in-flight manual Load live shapes fetch and never overwrites user input (P2-1)', async () => {
  perms.list = ['parsers:view', 'parsers:create', 'parsers:edit'];
  parsersForge.status.mockResolvedValue(baseStatus);

  // Initial auto-seed completes empty quickly; manual Load live shapes stays pending
  let resolveManual!: (val: unknown) => void;
  let manualSignal: AbortSignal | undefined;
  parsersForge.samples
    .mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'all',
      source: 'empty',
      total_shapes_seen: 0,
      unmatched_shapes_seen: 0,
      samples: [],
      shapes: [],
    })
    .mockImplementationOnce((_req: unknown, opts?: { signal?: AbortSignal }) => {
      manualSignal = opts?.signal;
      return new Promise((resolve) => {
        resolveManual = resolve;
      });
    });

  renderPanel({
    initialSourceHint: 'gcp_logging',
    scopeToSource: 'gcp_logging',
  });

  const loadBtn = (await screen.findByTestId('forge-load-live-shapes-btn')) as HTMLButtonElement;
  await waitFor(() => expect(loadBtn.disabled).toBe(false));

  fireEvent.click(loadBtn);
  await waitFor(() => expect(loadBtn.disabled).toBe(true));

  // User types while manual Load live shapes is in flight -> immediately aborts manual fetch & re-enables button
  const textarea = screen.getByLabelText('Raw log samples') as HTMLTextAreaElement;
  fireEvent.change(textarea, { target: { value: '{"typed_during_manual_load":true}' } });
  expect(manualSignal?.aborted).toBe(true);
  expect(loadBtn.disabled).toBe(false);

  resolveManual({
    source_type: 'gcp_logging',
    mode: 'all',
    source: 'live_catalog',
    total_shapes_seen: 1,
    unmatched_shapes_seen: 0,
    samples: ['{"late_manual_response":true}'],
    shapes: [],
  });
  await Promise.resolve();
  await Promise.resolve();

  expect(textarea.value).toBe('{"typed_during_manual_load":true}');
});

test('unmatched mode summary reports returned unmatched shapes count and resets liveSampleMode on source switch (P3-2)', async () => {
  perms.list = ['parsers:view', 'parsers:create', 'parsers:edit'];
  parsersForge.status.mockResolvedValue(baseStatus);
  parsersForge.samples
    // 1st call: initial mount auto-seed for source A
    .mockResolvedValueOnce({
      source_type: 'crowdstrike_fdr',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 14,
      unmatched_shapes_seen: 3,
      samples: ['{"event_simpleName":"DnsRequest"}'],
      shapes: [],
    })
    // 2nd call: explicit Load live shapes in Unmatched & drifted mode -> 3 unmatched shapes out of 14 total
    .mockResolvedValueOnce({
      source_type: 'crowdstrike_fdr',
      mode: 'unmatched',
      source: 'live_catalog',
      total_shapes_seen: 14,
      unmatched_shapes_seen: 3,
      samples: [
        '{"event_simpleName":"ProcessRollup2"}',
        '{"event_simpleName":"UserLogon"}',
        '{"event_simpleName":"PeFileWritten"}',
      ],
      shapes: [
        {
          shape_hash: '0000000000000001',
          shape_label: 'event_simpleName=ProcessRollup2',
          total_count: 1,
          unmatched_count: 1,
          drifted_count: 0,
          exemplar_count: 1,
          first_seen_ms: 1000,
          last_seen_ms: 1000,
        },
        {
          shape_hash: '0000000000000002',
          shape_label: 'event_simpleName=UserLogon',
          total_count: 1,
          unmatched_count: 1,
          drifted_count: 0,
          exemplar_count: 1,
          first_seen_ms: 1000,
          last_seen_ms: 1000,
        },
        {
          shape_hash: '0000000000000003',
          shape_label: 'event_simpleName=PeFileWritten',
          total_count: 1,
          unmatched_count: 1,
          drifted_count: 0,
          exemplar_count: 1,
          first_seen_ms: 1000,
          last_seen_ms: 1000,
        },
      ],
    })
    // 3rd call: auto-seed after navigating to source B
    .mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 4,
      unmatched_shapes_seen: 0,
      samples: ['{"logName":"projects/p/logs/stdout"}'],
      shapes: [],
    });

  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const { rerender } = render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <OcsfForgePanel
          logSourceId="lsrc_a"
          initialSourceHint="crowdstrike_fdr"
          scopeToSource="crowdstrike_fdr"
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );

  await waitFor(() =>
    expect(screen.getByTestId('forge-samples-status').textContent).toBe(
      'Loaded 14 shapes (3 unmatched)',
    ),
  );

  // Switch to Unmatched & drifted and load -> MUST report 3 unmatched shapes (NOT 14 shapes!)
  fireEvent.click(screen.getByTestId('forge-sample-mode-unmatched'));
  fireEvent.click(screen.getByTestId('forge-load-live-shapes-btn'));
  await waitFor(() =>
    expect(screen.getByTestId('forge-samples-status').textContent).toBe(
      'Loaded 3 unmatched shapes',
    ),
  );
  expect(screen.getByTestId('forge-sample-mode-unmatched').getAttribute('aria-pressed')).toBe('true');

  // Switch to a different scoped log source -> liveSampleMode MUST reset back to 'all'!
  rerender(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <OcsfForgePanel
          logSourceId="lsrc_b"
          initialSourceHint="gcp_logging"
          scopeToSource="gcp_logging"
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );

  await waitFor(() =>
    expect(screen.getByTestId('forge-sample-mode-all').getAttribute('aria-pressed')).toBe('true'),
  );
  expect(screen.getByTestId('forge-sample-mode-unmatched').getAttribute('aria-pressed')).toBe('false');
});

test('bounds 256 stratified samples to <=1.5 MiB before synth and reports shape coverage in toast (NAN-6237)', async () => {
  perms.list = ['parsers:view', 'parsers:create', 'parsers:edit'];
  parsersForge.status.mockResolvedValue(baseStatus);
  const largeSamples = Array.from(
    { length: 240 },
    (_, i) => `{"shape":"gcp_shape_${i}","payload":"${'x'.repeat(10 * 1024)}"}`,
  );
  parsersForge.samples.mockResolvedValueOnce({
    source_type: 'gcp_logging',
    mode: 'all',
    source: 'live_catalog',
    total_shapes_seen: 18,
    unmatched_shapes_seen: 2,
    samples: largeSamples,
    shapes: [],
  });
  parsersForge.synth.mockResolvedValueOnce({
    promoted: false,
    parser_name: 'gcp_logging_ocsf',
    source_type: 'gcp_logging',
    ocsf_version: '1.10.0',
    tenant_id: 'default',
    fingerprint: 'fp:gcp:bounded',
    backend_used: 'deterministic-offline',
    rounds_used: 1,
    hotswap_us: 0,
    diagnostics: [],
    verification: passingVerification,
    parser_vrl: '.class_uid = 4001',
    parser_yaml: 'name: gcp_logging_ocsf\nparser_vrl: ".class_uid = 4001"\n',
  });

  renderPanel({
    logSourceId: 'lsrc_gcp_cap',
    initialSourceHint: 'gcp_logging',
    scopeToSource: 'gcp_logging',
  });

  await waitFor(() =>
    expect(screen.getByTestId('forge-samples-status').textContent).toBe(
      'Loaded 18 shapes (2 unmatched)',
    ),
  );
  expect(parsersForge.samples).toHaveBeenCalledWith(
    {
      source_type: 'gcp_logging',
      log_source_id: 'lsrc_gcp_cap',
      mode: 'all',
      limit: 256,
    },
    expect.objectContaining({ signal: expect.any(AbortSignal) }),
  );

  fireEvent.click(screen.getByRole('button', { name: 'Build parser' }));
  await waitFor(() => expect(parsersForge.synth).toHaveBeenCalledTimes(1));

  const [synthReq] = parsersForge.synth.mock.calls[0];
  expect(synthReq.log_source_id).toBe('lsrc_gcp_cap');
  expect(synthReq.samples.length).toBeLessThanOrEqual(256);
  expect(synthReq.samples.length).toBeGreaterThan(100);
  const encoder = new TextEncoder();
  const totalBytes = synthReq.samples.reduce(
    (sum: number, s: string) => sum + encoder.encode(s).byteLength,
    0,
  );
  expect(totalBytes).toBeLessThanOrEqual(1536 * 1024);

  expect(toast).toHaveBeenCalledWith(
    expect.objectContaining({
      title: 'Built gcp_logging_ocsf',
      description: expect.stringContaining('(18 event shapes)'),
    }),
  );
});

test('bounds samples consistently across profile and validate mutations so oversized lines cannot trigger 413 (P2-1)', async () => {
  perms.list = ['parsers:view', 'parsers:create', 'parsers:edit'];
  parsersForge.status.mockResolvedValue(baseStatus);
  parsersForge.profile.mockResolvedValueOnce({
    ocsf_version: '1.10.0',
    profile: {
      envelope: 'none',
      format: { kind: 'json' },
      total_samples: 1,
      discriminator_path: null,
      discriminator_mutual_info: 0,
      sub_clusters: [],
      unwrapped_samples: [],
      raw_samples: [],
    },
  });
  parsersForge.validate.mockResolvedValue({
    parser_name: 'gcp_logging_ocsf',
    ocsf_version: '1.10.0',
    passed: true,
    golden_total: 1,
    golden_passed: 1,
    golden_failures: [],
    verification: passingVerification,
  });

  const oversized = `{"huge":"${'Z'.repeat(130 * 1024)}"}`;
  const validLine = '{"src_ip":"10.0.0.1","action":"allow"}';

  renderPanel({
    logSourceId: 'lsrc_bound_all',
    initialSourceHint: 'gcp_logging',
    scopeToSource: 'gcp_logging',
    initialSamples: [oversized, validLine],
  });

  await screen.findByTestId('forge-workbench');

  // 1. Profile via More menu -> skips >128 KiB line
  openMoreMenu();
  fireEvent.click(await screen.findByRole('menuitem', { name: /Profile/i }));
  await waitFor(() =>
    expect(parsersForge.profile).toHaveBeenCalledWith({
      samples: [validLine],
    }),
  );

  // 2. Validate via editing Parser YAML -> skips >128 KiB line
  fireEvent.change(screen.getByLabelText('Parser YAML'), {
    target: { value: 'name: gcp_logging_ocsf\nparser_vrl: ".class_uid = 4001"\n' },
  });
  openMoreMenu();
  fireEvent.click(await screen.findByRole('menuitem', { name: /Run checks/i }));
  await waitFor(() =>
    expect(parsersForge.validate).toHaveBeenCalledWith(
      expect.objectContaining({
        samples: [validLine],
      }),
    ),
  );
});
