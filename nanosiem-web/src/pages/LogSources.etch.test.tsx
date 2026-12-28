// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6185: Etch consolidation on Log Sources:
 * - Drift indicator + Drifted filter pill + Repair deep-link
 * - Pending-review notice linking to /settings/etch
 * - Standalone Auto-Forged Parsers section (only unmatched parsers)
 * - ?etch_parser=&revision= deep-link auto-opening EtchRevisionsSheet with syntax-highlighted YAML
 * - Quarantined shapes merged into UnassignedSources
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { ReactNode } from 'react';

const mocks = vi.hoisted(() => ({
  sources: [] as unknown[],
  listConnectStatus: vi.fn(),
  forgeStatus: vi.fn(),
  getRevisions: vi.fn(),
  listProposals: vi.fn(),
  listUnassigned: vi.fn(),
  synth: vi.fn(),
  toast: vi.fn(),
}));
const access = vi.hoisted(() => ({ permissions: new Set<string>() }));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1' },
    hasPermission: (p: string) => access.permissions.has(p),
  }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }), toast: mocks.toast }));
vi.mock('@/hooks/use-api', () => ({
  useLogSources: () => ({ data: mocks.sources, loading: false, refetch: vi.fn() }),
  useIngestionHistory: () => ({ data: [] }),
  useDeleteLogSource: () => ({ mutate: vi.fn() }),
  useToggleLogSource: () => ({ mutate: vi.fn() }),
  useDeployLogSource: () => ({ mutate: vi.fn() }),
  useUndeployLogSource: () => ({ mutate: vi.fn() }),
}));
vi.mock('@/hooks/use-deploy-job', () => ({ useDeployJob: () => null }));
vi.mock('@/components/log-sources/IngestionActivityChart', () => ({ IngestionActivityChart: () => null }));
vi.mock('@/components/add-data/LogSourcesPageShell', () => ({
  LogSourcesPageShell: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));
vi.mock('@/lib/api', () => ({
  ApiClientError: class extends Error {},
  api: {
    logSourceConnect: {
      listStatus: mocks.listConnectStatus,
      listUnassigned: mocks.listUnassigned,
      convert: vi.fn(),
    },
    listSourceConfigs: async () => [],
    connectorFeeds: { list: async () => [] },
    sourceScopes: { listRestricted: async () => ({ restricted: [] }) },
    addFeedSessions: { list: async () => ({ can_manage_all: false, sessions: [] }), discard: vi.fn() },
    parsersForge: {
      status: mocks.forgeStatus,
      revisions: mocks.getRevisions,
      listProposals: mocks.listProposals,
      synth: mocks.synth,
      rollback: vi.fn(),
      updateStatus: vi.fn(),
      deleteParser: vi.fn(),
    },
  },
}));

import { derivePendingDeploy, LogSources } from './LogSources';

const NOW = new Date().toISOString();

function renderPage(initialUrl = '/ingestion/log-sources') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initialUrl]}>
        <LogSources />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof ResizeObserver;
  access.permissions = new Set([
    'log_sources:view',
    'log_sources:create',
    'log_sources:edit',
    'parsers:view',
    'parsers:create',
    'parsers:edit',
    'search:execute',
  ]);
  mocks.sources = [
    {
      id: 'lsrc_okta',
      name: 'Okta System Log',
      source_type: 'okta_system',
      match_values: ['okta_system'],
      enabled: true,
      deployed: true,
      lifecycle_status: 'active',
      validated: true,
      namespace: 'default',
      created_at: NOW,
      updated_at: NOW,
      deployed_at: NOW,
    },
    {
      id: 'lsrc_aws',
      name: 'AWS CloudTrail',
      source_type: 'aws_cloudtrail',
      match_values: ['aws_cloudtrail'],
      enabled: true,
      deployed: true,
      lifecycle_status: 'active',
      validated: true,
      namespace: 'default',
      created_at: NOW,
      updated_at: NOW,
      deployed_at: NOW,
    },
  ];
  mocks.listConnectStatus.mockReset().mockResolvedValue([]);
  mocks.listUnassigned.mockReset().mockResolvedValue({
    window_hours: 24,
    install_token_mode: 'per_source',
    sources: [],
    unbound_tokens: [],
  });
  mocks.synth.mockReset();
  mocks.toast.mockReset();
  mocks.listProposals.mockReset().mockResolvedValue({
    proposals: [],
    total: 0,
    pending_review_count: 2,
  });
  mocks.forgeStatus.mockReset().mockResolvedValue({
    active_backend: 'deterministic_offline',
    via_melod: false,
    ocsf_version: '1.10.0',
    registry_generation: 3,
    total_parsers_loaded: 2,
    quarantined_fingerprints: 1,
    quarantined_events: 55,
    quarantined_entries: [
      {
        fingerprint: 'fp:json:github_webhook:abcdef1234567890',
        tenant_id: 'default',
        event_count: 55,
        source_hint: 'github_webhook',
        sample_lines: ['{"action":"completed","workflow_run":{"id":123}}'],
      },
    ],
    auto_forged_parsers: [
      {
        parser_name: 'okta_system_ocsf',
        source_type: 'okta_system',
        ocsf_version: '1.10.0',
        tenant_id: 'default',
        fingerprints: ['fp:json:okta:1'],
        backend_used: 'deterministic',
        revision: 2,
        updated_at_ms: Date.now(),
        yaml_bytes: 1024,
      },
      {
        parser_name: 'cloudflare_workers_ocsf',
        source_type: 'cloudflare_workers',
        ocsf_version: '1.10.0',
        tenant_id: 'default',
        fingerprints: ['fp:json:cf:1', 'fp:json:cf:2'],
        backend_used: 'deterministic',
        revision: 2,
        updated_at_ms: Date.now(),
        yaml_bytes: 1500,
      },
    ],
    drift_telemetry: [
      {
        parser_name: 'okta_system_ocsf',
        auto_forged: true,
        total_events: 400,
        base_event_fallbacks: 120,
        unmapped_key_spike_events: 10,
        fallback_ratio: 0.3,
        unmapped_spike_ratio: 0.025,
        baseline_initialized: true,
        baseline_unmapped_keys: [],
        novel_unmapped_keys: ['actor_device_id'],
        unmapped_key_spike_samples: [],
      },
    ],
    drift_policy: {
      min_events: 50,
      max_fallback_ratio: 0.15,
      max_unmapped_spike_ratio: 0.2,
      min_novel_unmapped_keys: 2,
      min_drift_samples: 3,
    },
    auto_heal: {
      enabled: true,
      pending_review_count: 2,
    },
  });
  mocks.getRevisions.mockReset().mockResolvedValue({
    parser_name: 'cloudflare_workers_ocsf',
    current_revision: 2,
    status: 'active',
    revisions: [
      {
        revision: 2,
        yaml_body: 'name: cloudflare_workers_ocsf\nparser_vrl: ".class_uid = 4002"\n',
        backend_used: 'deterministic',
        created_at: NOW,
        change_reason: 'Auto-forged from quarantine',
      },
    ],
  });
});

afterEach(cleanup);

describe('LogSources Etch consolidation (NAN-6185)', () => {
  it('shows Drifted filter, inline drift repair link, pending-review notice, standalone parsers, and quarantined shapes', async () => {
    renderPage();

    // Pending-review notice links to /settings/etch
    const notice = await screen.findByTestId('etch-pending-reviews-notice');
    expect(notice.textContent).toContain('2');
    expect(within(notice).getByRole('link').getAttribute('href')).toBe('/settings/etch');

    // Drifted filter chip filters down to Okta only
    const driftedChip = await screen.findByRole('button', { name: /Drifted/i });
    expect(driftedChip.getAttribute('data-warn')).toBe('true');
    fireEvent.click(driftedChip);
    await waitFor(() => {
      expect(screen.getByText('Okta System Log')).toBeTruthy();
      expect(screen.queryByText('AWS CloudTrail')).toBeNull();
    });

    // Repair link points straight to Log Source Detail ?tab=forge
    const repairLink = screen.getByRole('link', { name: /Repair/i });
    expect(repairLink.getAttribute('href')).toBe('/ingestion/log-sources/lsrc_okta?tab=forge');

    // Standalone section shows cloudflare_workers_ocsf (unmatched) and NOT okta_system_ocsf (already matched)
    const standalone = await screen.findByTestId('standalone-etch-parsers');
    expect(standalone.textContent).toContain('cloudflare_workers_ocsf');
    expect(standalone.textContent).not.toContain('okta_system_ocsf');

    // Quarantined fingerprint is surfaced inline inside UnassignedSources
    const unassigned = await screen.findByTestId('unassigned-sources');
    expect(unassigned.textContent).toContain('github_webhook');
    const forgeBtn = within(unassigned).getByRole('button', { name: /Forge/i });
    expect(forgeBtn).toBeTruthy();
    expect(within(unassigned).getByRole('button', { name: /Add source/i })).toBeTruthy();

    // Fable P2-6: list page requests lightweight status without full sample bodies
    expect(mocks.forgeStatus).toHaveBeenCalledWith({ includeSamples: false });

    // Fable P2-4: clicking Forge opens a ConfirmDialog before calling synth
    fireEvent.click(forgeBtn);
    const confirmDialog = await screen.findByRole('alertdialog');
    expect(confirmDialog.textContent).toContain('fp:json:github_webhook:abcdef1234567890');
    expect(mocks.synth).not.toHaveBeenCalled();
  });

  it('auto-opens EtchRevisionsSheet when ?etch_parser=&revision= query params are present', async () => {
    renderPage('/ingestion/log-sources?etch_parser=cloudflare_workers_ocsf&revision=2');

    const sheet = await screen.findByTestId('forge-revisions-sheet');
    await waitFor(() => {
      expect(mocks.getRevisions).toHaveBeenCalledWith('cloudflare_workers_ocsf');
      expect(sheet.textContent).toContain('cloudflare_workers_ocsf');
      expect(sheet.textContent).toContain('name: cloudflare_workers_ocsf');
    });
  });

  it('exposes the unscoped fleet Etch workbench via ?workbench=1 and header toggle (Fable P1-5)', async () => {
    renderPage('/ingestion/log-sources?workbench=1');

    const workbench = await screen.findByTestId('log-sources-etch-workbench');
    expect(within(workbench).getByTestId('ocsf-forge-panel')).toBeTruthy();
    expect(screen.getByTestId('open-etch-workbench-btn').textContent).toContain('Back to sources');
  });

  it('aborts Forge and shows a destructive toast instead of falling back to truncated sample_preview (Fable R2 P2-3)', async () => {
    mocks.forgeStatus.mockImplementation(async (opts?: { includeSamples?: boolean }) => {
      if (opts?.includeSamples === true) {
        throw new Error('503 upstream unavailable');
      }
      return {
        active_backend: 'deterministic_offline',
        via_melod: false,
        ocsf_version: '1.10.0',
        registry_generation: 3,
        total_parsers_loaded: 2,
        quarantined_fingerprints: 1,
        quarantined_events: 12,
        quarantined_entries: [
          {
            fingerprint: 'fp:json:truncated_only:9999',
            tenant_id: 'default',
            event_count: 12,
            source_hint: 'github_webhook',
            sample_lines: [],
            sample_count: 4,
            sample_preview: '{"truncated":"preview-only',
          },
        ],
        auto_forged_parsers: [],
        drift_telemetry: [],
        drift_policy: {
          min_events: 50,
          max_fallback_ratio: 0.15,
          max_unmapped_spike_ratio: 0.2,
          min_novel_unmapped_keys: 2,
          min_drift_samples: 3,
        },
      };
    });

    renderPage();

    const unassigned = await screen.findByTestId('unassigned-sources');
    const forgeBtn = within(unassigned).getByRole('button', { name: /Forge/i });
    fireEvent.click(forgeBtn);

    const dialog = await screen.findByRole('alertdialog');
    const confirmBtn = within(dialog).getByRole('button', { name: /Forge & publish/i });
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(mocks.forgeStatus).toHaveBeenCalledWith({ includeSamples: true });
      expect(mocks.toast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Failed to load quarantined samples',
          variant: 'destructive',
        }),
      );
    });
    expect(mocks.synth).not.toHaveBeenCalled();
  });

  it('NAN-6222: never claims "no parser is live" for an active deployed parser with low parse rate', async () => {
    mocks.sources = [
      {
        id: 'lsrc_ops_api',
        name: 'ops_platform_api',
        source_type: 'routed',
        match_values: ['ops_platform_api'],
        enabled: true,
        deployed: true,
        lifecycle_status: 'active',
        validated: true,
        parser_vrl: '# Deterministically compiled by etch\np = parse_json!(.message)\n.class_uid = 6003',
        namespace: 'default',
        created_at: NOW,
        updated_at: NOW,
        deployed_at: NOW,
      },
      {
        id: 'lsrc_draft_wh',
        name: 'github_webhook',
        source_type: 'routed',
        match_values: ['github_webhook'],
        enabled: true,
        deployed: false,
        lifecycle_status: 'draft',
        validated: false,
        parser_vrl: '. = .',
        namespace: 'default',
        created_at: NOW,
        updated_at: NOW,
        deployed_at: null,
      },
    ];
    mocks.listConnectStatus.mockResolvedValue([
      {
        source_id: 'lsrc_ops_api',
        route_key: 'ops_platform_api',
        state: 'receiving',
        enabled: true,
        deployed: true,
        lifecycle_status: 'active',
        push_capable: true,
        events_24h: 200,
        active_tokens: 1,
        health_state: 'not_parsed',
        health_reason: 'Only 46% of events parsed since parser publish',
        parsed_pct: 46.0,
        recent_parsed_pct: 46.0,
        parser_updated_at: NOW,
      },
      {
        source_id: 'lsrc_draft_wh',
        route_key: 'github_webhook',
        state: 'receiving_unparsed',
        enabled: true,
        deployed: false,
        lifecycle_status: 'draft',
        push_capable: true,
        events_24h: 18,
        active_tokens: 1,
        health_state: 'not_parsed',
        health_reason: '18 events arrived while parser is still in draft.',
        parsed_pct: 0.0,
      },
    ]);

    renderPage();

    // Deployed active parser with 46% parse rate must show "Only 46.0% of events parsed cleanly"
    // and action "Review parser" (NEVER "Events are arriving, but no parser is live" or "Finish the parser")!
    expect(await screen.findByText('Only 46.0% of events parsed cleanly')).toBeTruthy();
    expect(screen.getByText('Review parser')).toBeTruthy();
    // Draft source genuinely without a live parser STILL shows "Events are arriving, but no parser is live" once.
    const noParserAlerts = screen.getAllByText('Events are arriving, but no parser is live');
    expect(noParserAlerts).toHaveLength(1);
    expect(screen.getByText('18 events arrived while parser is still in draft.')).toBeTruthy();
  });
});

describe('derivePendingDeploy (NAN-6239)', () => {
  const base = {
    id: 'lsrc_test',
    name: 'GCP Logging',
    source_type: 'gcp_logging',
    namespace: 'default',
    timezone: 'UTC',
    parser_vrl: '.class_uid = 6003',
    validated: true,
    deployed: true,
    enabled: true,
    stale_alert_enabled: false,
    stale_threshold_minutes: 60,
    source_parser_linked: false,
    created_at: '2026-12-20T00:00:00Z',
    deployed_at: '2026-12-24T00:00:00Z',
    updated_at: '2026-12-27T12:00:00Z',
  };

  it('ignores updated_at bumps from metadata/attestation when pipeline_updated_at <= deployed_at', () => {
    expect(
      derivePendingDeploy({
        ...base,
        pipeline_updated_at: '2026-12-24T00:00:00Z',
      }),
    ).toBe(false);
  });

  it('flags pending deploy when pipeline_updated_at > deployed_at', () => {
    expect(
      derivePendingDeploy({
        ...base,
        pipeline_updated_at: '2026-12-27T12:00:00Z',
      }),
    ).toBe(true);
  });

  it('falls back to updated_at when pipeline_updated_at is absent or null (N-1 API compat)', () => {
    expect(derivePendingDeploy({ ...base, pipeline_updated_at: undefined })).toBe(true);
    expect(derivePendingDeploy({ ...base, pipeline_updated_at: null })).toBe(true);
    expect(
      derivePendingDeploy({
        ...base,
        updated_at: '2026-12-24T00:00:00Z',
        pipeline_updated_at: null,
      }),
    ).toBe(false);
  });
});
