// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest';
import {
  ParsersForgeApi,
  type ForgeProfileResponse,
  type ForgeRepairResponse,
  type ForgeStatusResponse,
  type ForgeSynthResponse,
  type ForgeValidateResponse,
  type ForgeVerificationReport,
} from '@/lib/api/parsers-forge';

const parsersForge = vi.hoisted(() => ({
  status: vi.fn(),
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
const toast = vi.hoisted(() => vi.fn());
const perms = vi.hoisted(() => ({ list: ['parsers:view', 'parsers:create', 'parsers:edit'] as string[], airGap: false }));

vi.mock('@/lib/api', () => ({ api: { parsersForge } }));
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

function renderPanel() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <OcsfForgePanel />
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
});

afterEach(cleanup);

test('renders active meloD provider/model, quarantine counts, and drift telemetry', async () => {
  parsersForge.status.mockResolvedValue(baseStatus);
  renderPanel();

  const badge = await screen.findByTestId('forge-active-provider');
  expect(badge.textContent).toContain('pivt routing');
  expect(badge.textContent).toContain('self-hosted / local-endpoint-model');

  const kpis = screen.getByTestId('forge-kpi-grid');
  expect(kpis.textContent).toContain('145 events held');
  expect(kpis.textContent).toContain('68 total');

  const quarantine = screen.getByTestId('forge-quarantine-table');
  expect(within(quarantine).getByText('fp:json:acme_fw:v1')).toBeTruthy();

  const drift = screen.getByTestId('forge-drift-section');
  expect(within(drift).getByText('conduit_proxy_ocsf')).toBeTruthy();
  expect(within(drift).getByText('edge_region')).toBeTruthy();
  expect(within(drift).getByText('tls_ja4')).toBeTruthy();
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

test('supports 1-click Load from quarantine -> Profile -> Forge & Promote -> Validate', async () => {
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
    promoted: true,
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

  fireEvent.click(screen.getByRole('button', { name: 'Profile' }));
  expect((await screen.findByTestId('forge-profile-result')).textContent).toContain('Network Activity (4001, 92.0%)');

  fireEvent.click(screen.getByRole('button', { name: 'Forge & Promote' }));
  await waitFor(() =>
    expect(parsersForge.synth).toHaveBeenCalledWith(
      expect.objectContaining({
        source_hint: 'acme_fw',
        fingerprint: 'fp:json:acme_fw:v1',
        promote: true,
      }),
    ),
  );
  expect(parsersForge.synth.mock.calls[0][0]).not.toHaveProperty('tenant_id');
  expect((await screen.findByTestId('forge-synth-result')).textContent).toContain('PROMOTED · gen 5 · 412 µs');

  fireEvent.click(screen.getByRole('button', { name: 'Validate' }));
  expect((await screen.findByTestId('forge-validate-result')).textContent).toContain('Validation Passed');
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
  fireEvent.click(await within(driftSection).findByRole('button', { name: 'Repair & Promote' }));

  await waitFor(() =>
    expect(parsersForge.repair).toHaveBeenCalledWith(
      expect.objectContaining({
        parser_name: 'conduit_proxy_ocsf',
        promote: true,
      }),
    ),
  );
  expect(parsersForge.repair.mock.calls[0][0]).not.toHaveProperty('tenant_id');
  const result = await screen.findByTestId('forge-repair-result');
  expect(result.textContent).toContain('v1 KEPT LIVE');
  expect(result.textContent).toContain('Golden sample regression detected');
  expect(result.textContent).toContain('golden[1] expected class_uid=4002');
});

test('disables forge and promote controls when caller lacks parsers:create / parsers:edit', async () => {
  perms.list = ['parsers:view'];
  parsersForge.status.mockResolvedValue(baseStatus);
  renderPanel();

  await screen.findByTestId('forge-workbench');
  fireEvent.change(screen.getByLabelText('Raw log samples'), { target: { value: '{"msg":"hi"}' } });
  expect((screen.getByRole('button', { name: 'Forge' }) as HTMLButtonElement).disabled).toBe(true);
  expect((screen.getByRole('button', { name: 'Forge & Promote' }) as HTMLButtonElement).disabled).toBe(true);
  expect((screen.getByRole('button', { name: 'Profile' }) as HTMLButtonElement).disabled).toBe(false);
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

  const promoteBtn = screen.getByRole('button', { name: 'Promote Draft' });
  fireEvent.click(promoteBtn);

  await waitFor(() =>
    expect(parsersForge.promote).toHaveBeenCalledWith(
      expect.objectContaining({
        yaml: editedYaml,
      }),
    ),
  );
  expect(parsersForge.synth).not.toHaveBeenCalled();
  expect((await screen.findByTestId('forge-promote-result')).textContent).toContain('DIRECT PROMOTED');
  expect(screen.getByTestId('forge-promote-result').textContent).toContain('synced 2/2');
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
  fireEvent.click(screen.getByRole('button', { name: 'Validate' }));
  await screen.findByTestId('forge-validate-result');

  fireEvent.click(screen.getByRole('button', { name: 'Promote Draft' }));
  await screen.findByTestId('forge-promote-result');
  expect(screen.getByRole('button', { name: 'Promote Draft' })).toBeTruthy();

  // 2. Click "Load in Forge" on entry 2 — stale YAML and results MUST clear so entry 1's YAML cannot be promoted under entry 2.
  fireEvent.click(loadButtons[1]);
  expect((screen.getByLabelText('Quarantined fingerprint') as HTMLInputElement).value).toBe('fp:json:beta_vpn:v2');
  expect((screen.getByLabelText('Source hint') as HTMLInputElement).value).toBe('beta_vpn');
  expect((screen.getByLabelText('Parser YAML') as HTMLTextAreaElement).value).toBe('');
  expect(screen.queryByTestId('forge-validate-result')).toBeNull();
  expect(screen.queryByTestId('forge-promote-result')).toBeNull();
  expect(screen.queryByRole('button', { name: 'Promote Draft' })).toBeNull();
  expect(screen.getByRole('button', { name: 'Forge & Promote' })).toBeTruthy();
});

test('shows Agent bundle button when a draft exists and serializes log_source_id on synth/promote (Wave 23)', async () => {
  parsersForge.status.mockResolvedValue(baseStatus);
  renderPanel();
  await screen.findByTestId('forge-workbench');

  expect(screen.queryByTestId('forge-agent-bundle-btn')).toBeNull();
  fireEvent.change(screen.getByLabelText('Source hint'), { target: { value: 'acme_fw' } });
  fireEvent.change(screen.getByLabelText('Raw log samples'), {
    target: { value: '{"msg":"hi","token":"nit_SECRET_KEY_123456"}' },
  });
  fireEvent.change(screen.getByLabelText('Parser YAML'), {
    target: { value: 'name: acme_fw_ocsf\nparser_vrl: ".class_uid = 4001"\n' },
  });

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

test('opens Forge Profiles drawer, lists loaded profiles, and triggers local/remote sync (NAN-6107)', async () => {
  parsersForge.status.mockResolvedValue({ ...baseStatus, forge_profiles_loaded: 2 });
  parsersForge.listProfiles.mockResolvedValue({
    revision: 'fp-1234567890abcdef',
    loaded_at_ms: 1764345600000,
    total: 2,
    source_url: null,
    default_sync_url: 'https://github.com/nano-rs/forge-profiles',
    profiles_dir: '/tmp/nano-ocsf-live/forge-profiles',
    profiles: [
      {
        id: 'av_edr_syslog_kv',
        display_name: 'AV / EDR Syslog KV & Pipe-KV',
        vendor: 'Generic AV/EDR',
        product: 'Endpoint Detection',
        description: 'Windows backslash paths and bracket/pipe prefixes.',
        class_uid: 2004,
        bindings_count: 6,
        has_extract_regex: false,
        source: 'builtin',
        digest: 'abcdef0123456789',
      },
    ],
  });
  parsersForge.syncProfiles.mockResolvedValue({
    synced: true,
    mode: 'local_reload',
    revision: 'fp-fedcba0987654321',
    loaded_at_ms: 1764345601000,
    total: 3,
    source_url: null,
    default_sync_url: 'https://github.com/nano-rs/forge-profiles',
    profiles_dir: '/tmp/nano-ocsf-live/forge-profiles',
    synced_nodes: ['http://127.0.0.1:18080'],
    failed_nodes: [],
    sync_complete: true,
    profiles: [],
  });

  renderPanel();
  const trigger = await screen.findByTestId('forge-profiles-trigger');
  await waitFor(() => expect(trigger.textContent).toContain('(2)'));
  fireEvent.click(trigger);

  expect(await screen.findByText('av_edr_syslog_kv')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Reload Local' }));
  await waitFor(() => expect(parsersForge.syncProfiles).toHaveBeenCalledWith({ local_only: true }));
});

test('disables and hides remote profile sync in air-gap mode while keeping Reload Local available', async () => {
  perms.airGap = true;
  parsersForge.status.mockResolvedValue(baseStatus);
  parsersForge.listProfiles.mockResolvedValue({
    revision: 'fp-1234567890abcdef',
    loaded_at_ms: 1764345600000,
    total: 1,
    source_url: null,
    default_sync_url: 'https://github.com/nano-rs/forge-profiles',
    profiles_dir: '/tmp/nano-ocsf-live/forge-profiles',
    profiles: [],
  });

  renderPanel();
  const trigger = await screen.findByTestId('forge-profiles-trigger');
  fireEvent.click(trigger);

  await screen.findByRole('button', { name: 'Reload Local' });
  expect(screen.queryByRole('button', { name: /Sync Remote/ })).toBeNull();
  expect(screen.getByTestId('forge-profiles-airgap-note').textContent).toContain('remote sync disabled');
  perms.airGap = false;
});
