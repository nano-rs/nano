// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type {
  BaselineChangeWindowsListResponse,
  BaselineDefinitionsListResponse,
  BaselineEntityTagsListResponse,
  BaselineEpisodeDetailResponse,
  BaselineEpisodesListResponse,
  BaselineHealthResponse,
  EntityBaselineSummary,
  HostRoutesBaselineSummary,
} from '@/lib/api/baselines';

const mocks = vi.hoisted(() => ({
  capabilities: {
    cases: true,
    continuousBaselines: true,
  } as Record<string, boolean>,
  permissions: new Set<string>(['prevalence:view', 'detections:create', 'cases:create', 'alerts:close']),
  toast: vi.fn(),
  listEpisodes: vi.fn(),
  getEpisode: vi.fn(),
  promoteCase: vi.fn(),
  draftRule: vi.fn(),
  recordRuling: vi.fn(),
  getEntityBaseline: vi.fn(),
  getHostRoutesBaseline: vi.fn(),
  listDefinitions: vi.fn(),
  createDefinition: vi.fn(),
  updateDefinition: vi.fn(),
  deleteDefinition: vi.fn(),
  syncDefinitions: vi.fn(),
  getHealth: vi.fn(),
  listEntityTags: vi.fn(),
  upsertEntityTag: vi.fn(),
  deleteEntityTag: vi.fn(),
  listChangeWindows: vi.fn(),
  createChangeWindow: vi.fn(),
  cancelChangeWindow: vi.fn(),
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    edition: 'enterprise',
    version: '2.7.3-rc.1',
    capabilities: new Proxy(mocks.capabilities, {
      get: (target, key) => Boolean(target[String(key)]),
    }),
  }),
  useCapabilitiesOptional: () => ({
    edition: 'enterprise',
    version: '2.7.3-rc.1',
    capabilities: new Proxy(mocks.capabilities, {
      get: (target, key) => Boolean(target[String(key)]),
    }),
  }),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mocks.permissions.has(p),
  }),
}));

vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: mocks.toast }),
}));

vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/pages/Prevalence', () => ({
  PrevalenceContent: ({ embedded }: { embedded?: boolean }) => (
    <div data-testid="mock-prevalence-content" data-embedded={embedded ? 'true' : 'false'}>
      Fleet Rarity View
    </div>
  ),
}));

vi.mock('@/lib/api', () => ({
  api: {
    baselines: {
      listEpisodes: (...args: unknown[]) => mocks.listEpisodes(...args),
      getEpisode: (...args: unknown[]) => mocks.getEpisode(...args),
      promoteCase: (...args: unknown[]) => mocks.promoteCase(...args),
      draftRule: (...args: unknown[]) => mocks.draftRule(...args),
      recordRuling: (...args: unknown[]) => mocks.recordRuling(...args),
      getEntityBaseline: (...args: unknown[]) => mocks.getEntityBaseline(...args),
      getHostRoutesBaseline: (...args: unknown[]) => mocks.getHostRoutesBaseline(...args),
      listDefinitions: (...args: unknown[]) => mocks.listDefinitions(...args),
      createDefinition: (...args: unknown[]) => mocks.createDefinition(...args),
      updateDefinition: (...args: unknown[]) => mocks.updateDefinition(...args),
      deleteDefinition: (...args: unknown[]) => mocks.deleteDefinition(...args),
      syncDefinitions: (...args: unknown[]) => mocks.syncDefinitions(...args),
      getHealth: (...args: unknown[]) => mocks.getHealth(...args),
      listEntityTags: (...args: unknown[]) => mocks.listEntityTags(...args),
      upsertEntityTag: (...args: unknown[]) => mocks.upsertEntityTag(...args),
      deleteEntityTag: (...args: unknown[]) => mocks.deleteEntityTag(...args),
      listChangeWindows: (...args: unknown[]) => mocks.listChangeWindows(...args),
      createChangeWindow: (...args: unknown[]) => mocks.createChangeWindow(...args),
      cancelChangeWindow: (...args: unknown[]) => mocks.cancelChangeWindow(...args),
    },
  },
}));

import { Baselines } from './Baselines';

const SAMPLE_EPISODE = {
  id: 'ep_01',
  fingerprint: 'fp_01',
  title: 'Unusual IAM AttachRolePolicy by ci-deployer',
  primarySubject: 'arn:aws:iam::123456789012:role/ci-deployer',
  primarySubjectKind: 'iam_role',
  families: ['cloud_iam', 'identity'],
  relations: ['principal_api_operation'],
  deviationCount: 2,
  maxSurpriseBits: 11.4,
  priorityScore: 0.91,
  coverage: 'thin' as const,
  activeDays: 3,
  shadow: false,
  privileged: true,
  status: 'open' as const,
  originSourceTypes: ['aws_cloudtrail'],
  firstSeen: '2026-12-22T10:00:00Z',
  lastSeen: '2026-12-22T11:30:00Z',
  triageSummary: 'Role attached AdministratorAccess outside normal CI deploy window.',
  triageVerdict: 'likely_true_positive',
  caseId: null,
  suggestedRuleId: null,
  benignChecks: [
    {
      checkType: 'deploy_marker' as const,
      outcome: 'refuted' as const,
      summary: 'No matching deployment marker in window',
      checkedAt: '2026-12-22T11:31:00Z',
    },
    {
      checkType: 'tenured_peer_rollout' as const,
      outcome: 'not_checkable' as const,
      summary: 'Fewer than 3 peer roles in account',
      checkedAt: '2026-12-22T11:31:00Z',
    },
  ],
};

const SAMPLE_LIST: BaselineEpisodesListResponse = {
  items: [SAMPLE_EPISODE],
  total: 1,
  shadowCount: 4,
  baselineVersion: 2,
  supportsDeviations: true,
};

const SAMPLE_DETAIL: BaselineEpisodeDetailResponse = {
  episode: SAMPLE_EPISODE,
  measurements: [
    {
      deviationUid: 'dev_01',
      relation: 'principal_api_operation',
      family: 'cloud_iam',
      subject: 'arn:aws:iam::123456789012:role/ci-deployer',
      object: 'iam:AttachRolePolicy',
      observed: 3,
      expected: 0.02,
      peerExpected: 0.05,
      surpriseBits: 11.4,
      activeDays: 3,
      coverage: 'thin',
      baselineVersion: 2,
      shadow: false,
      originSourceType: 'aws_cloudtrail',
      parserQuarantined: false,
      fastLaneEwma: 4.2,
      lexicalPerplexityBits: 0,
      privilegedBudget30d: 7,
      eventTime: '2026-12-22T11:25:00Z',
      exemplarEventUids: ['evt_101', 'evt_102'],
    },
  ],
  hydratedExemplars: [
    {
      eventUid: 'evt_101',
      timestamp: '2026-12-22T11:25:00Z',
      classUid: 6003,
      sourceType: 'aws_cloudtrail',
      summary: 'AttachRolePolicy AdministratorAccess',
      fields: { 'api.operation': 'AttachRolePolicy', 'cloud.account.uid': '123456789012' },
    },
  ],
  recommendedRuleQuery: 'deviation.relation="principal_api_operation" deviation.surprise_bits>=8',
  recommendedRuleDataset: 'deviations',
  baselineVersion: 2,
};

const SAMPLE_ENTITY: EntityBaselineSummary = {
  tenant: 'default',
  subject: 'alice@example.com',
  coverage: 'established',
  active_days: 24,
  total_events: 18420,
  first_seen_day: 20400,
  last_seen_day: 20424,
  baseline_version: 2,
  erasure_generation: 0,
  privileged_budget_30d: 3,
  privileged_budget_saturated: false,
  volume_median_log_q: 38.4,
  volume_mad_log_q: 4.2,
  novelty_rate_28d: 0.045,
  contributing_sources: ['okta', 'aws_cloudtrail'],
  normal_behaviors: [
    {
      relation: 'user_app_login',
      subject: 'alice@example.com',
      object: 'github-enterprise',
      first_seen_day: 20400,
      last_seen_day: 20424,
      day_bitmap: 0xff,
      block_bitmap: 0xff,
      active_days: 21,
      active_blocks: 60,
      count: 410,
      unreviewed_days: 0,
      flags: 0,
      contributing_sources: ['okta'],
    },
  ],
};

const SAMPLE_ROUTES: HostRoutesBaselineSummary = {
  tenant: 'default',
  host: 'api.example.com',
  route_cap: 512,
  overflow_active: false,
  erasure_generation: 0,
  baseline_version: 2,
  spa_catch_all_fingerprint: {
    size_log_bucket: 12,
    content_type: 'text/html',
  },
  routes: [
    {
      route_template: '/v1/orders/{id}',
      admitted: true,
      request_count: 14200,
      distinct_clients_est: 890,
      discarded_id_cardinality_est: 4120,
      status_2xx: 13900,
      status_3xx: 0,
      status_4xx: 280,
      status_5xx: 20,
      catch_all_404s: 12,
      waf_blocked: 14,
      waf_blocked_ratio: 0.001,
      low_bot_score: 42,
      bot_score_observed: 14200,
      low_bot_score_ratio: 0.003,
      method_mask: 3,
      query_param_names: ['cursor', 'limit'],
      fast_lane_ewma_peak: 3.1,
    },
  ],
};

const SAMPLE_DEFINITIONS: BaselineDefinitionsListResponse = {
  items: [
    {
      slug: 'process.host_parent_child',
      version: 2,
      origin: 'builtin',
      channelId: null,
      name: 'Parent to child process',
      description: 'Endpoint process spawn tree baseline.',
      family: 'process',
      mode: 'categorical',
      privileged: false,
      enabled: true,
      shadow: false,
      defaultEnabled: true,
      defaultShadow: false,
      spec: null,
      updatedBy: null,
      createdAt: '2026-12-01T00:00:00Z',
      updatedAt: '2026-12-22T00:00:00Z',
    },
  ],
  total: 1,
  enabledCount: 1,
  shadowCount: 0,
  builtinCount: 1,
  channelCount: 0,
  customCount: 0,
  channelStatus: null,
};

const SAMPLE_HEALTH_CLEAN: BaselineHealthResponse = {
  windowDays: 30,
  overall: {
    confirmed: 8,
    benignFp: 2,
    precisionAtEscalation: 0.8,
    wilsonLowerBound: 0.49,
    totalEscalated: 10,
    totalTriaged: 25,
    totalAutoSuppressed: 0,
    escalationRate: 0.4,
    abstainRate: 0.12,
  },
  byRelation: [],
  byPack: [],
  noisyEntities: [],
  activeChangeWindowsCount: 0,
  activeAgentSuppressionsCount: 0,
};

const SAMPLE_ENTITY_TAGS: BaselineEntityTagsListResponse = {
  items: [
    {
      id: 'tag_01',
      entityKind: 'host',
      entityValue: 'dc-01.corp.local',
      tier: 'tier0',
      cohort: 'domain-controllers',
      notes: 'Primary AD DC',
      createdAt: '2026-12-20T00:00:00Z',
      updatedAt: '2026-12-20T00:00:00Z',
    },
  ],
  total: 1,
};

const SAMPLE_CHANGE_WINDOWS: BaselineChangeWindowsListResponse = {
  items: [
    {
      id: 'win_01',
      title: 'K8s control plane patch',
      windowKind: 'deploy',
      scopeKind: 'cohort',
      scopeValue: 'k8s-prod',
      startsAt: '2026-12-24T12:00:00Z',
      endsAt: '2026-12-24T18:00:00Z',
      reason: 'CHG-4041',
      createdBy: 'u_01',
      createdAt: '2026-12-24T11:00:00Z',
      active: true,
    },
  ],
  total: 1,
  activeCount: 1,
};

let lastLocation = '';
function LocationProbe() {
  const loc = useLocation();
  lastLocation = `${loc.pathname}${loc.search}${loc.hash}`;
  return <div data-testid="loc-probe">{lastLocation}</div>;
}

function renderBaselines(
  initialEntry = '/baselines',
  defaultTab?: 'unusual' | 'baselines' | 'definitions' | 'rarity',
) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <Routes>
          <Route path="/baselines" element={<Baselines defaultTab={defaultTab} />} />
          <Route path="/prevalence" element={<Baselines defaultTab={defaultTab ?? 'rarity'} />} />
          <Route path="*" element={<LocationProbe />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

async function selectRadixOption(trigger: HTMLElement, optionName: string | RegExp) {
  fireEvent.click(trigger);
  fireEvent.click(await screen.findByRole('option', { name: optionName }));
}

beforeEach(() => {
  if (typeof globalThis.ResizeObserver === 'undefined') {
    globalThis.ResizeObserver = class ResizeObserver {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  }
  Element.prototype.scrollIntoView = vi.fn();
  Element.prototype.hasPointerCapture = () => false;
  Element.prototype.setPointerCapture = () => {};
  Element.prototype.releasePointerCapture = () => {};
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    configurable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
  mocks.capabilities = { cases: true, continuousBaselines: true };
  mocks.permissions = new Set(['prevalence:view', 'detections:create', 'cases:create', 'alerts:close']);
  mocks.toast.mockReset();
  mocks.listEpisodes.mockReset().mockResolvedValue(SAMPLE_LIST);
  mocks.getEpisode.mockReset().mockResolvedValue(SAMPLE_DETAIL);
  mocks.promoteCase.mockReset().mockResolvedValue({
    caseId: 'case_99',
    episodeId: 'ep_01',
    status: 'escalated',
  });
  mocks.draftRule.mockReset().mockResolvedValue({
    ruleId: 'rule_77',
    name: 'unusual_iam_attach_role_policy',
    dataset: 'deviations',
    baselineVersion: 2,
    mode: 'staging',
    query: SAMPLE_DETAIL.recommendedRuleQuery,
  });
  mocks.recordRuling.mockReset().mockResolvedValue({
    episodeId: 'ep_01',
    status: 'resolved',
    verdict: 'true_positive',
  });
  mocks.getEntityBaseline.mockReset().mockResolvedValue(SAMPLE_ENTITY);
  mocks.getHostRoutesBaseline.mockReset().mockResolvedValue(SAMPLE_ROUTES);
  mocks.listDefinitions.mockReset().mockResolvedValue(SAMPLE_DEFINITIONS);
  mocks.createDefinition.mockReset();
  mocks.updateDefinition.mockReset();
  mocks.deleteDefinition.mockReset();
  mocks.syncDefinitions.mockReset();
  mocks.getHealth.mockReset().mockResolvedValue(SAMPLE_HEALTH_CLEAN);
  mocks.listEntityTags.mockReset().mockResolvedValue(SAMPLE_ENTITY_TAGS);
  mocks.upsertEntityTag.mockReset().mockResolvedValue(SAMPLE_ENTITY_TAGS.items[0]);
  mocks.deleteEntityTag.mockReset().mockResolvedValue(undefined);
  mocks.listChangeWindows.mockReset().mockResolvedValue(SAMPLE_CHANGE_WINDOWS);
  mocks.createChangeWindow.mockReset().mockResolvedValue(SAMPLE_CHANGE_WINDOWS.items[0]);
  mocks.cancelChangeWindow.mockReset().mockResolvedValue(undefined);
  lastLocation = '';
});

afterEach(cleanup);

describe('Unified Baselines page', () => {
  it('renders 4 tabs on nano/spool, supports Show shadow toggle in Controls, and opens inline summary + DetailSheet drilldown with actions', async () => {
    renderBaselines('/baselines');

    const tabs = screen.getAllByRole('tab').map((el) => el.textContent?.trim());
    expect(tabs).toEqual(['Unusual activity', 'Baselines', 'Definitions', 'Rarity']);

    // Wait for episodes to load: calm 5-column row + tab episode count
    const row = await screen.findByTestId('baseline-episode-row');
    expect(within(row).getByText(SAMPLE_EPISODE.primarySubject)).toBeTruthy();
    expect(within(row).getByText(SAMPLE_EPISODE.title)).toBeTruthy();
    expect(within(row).getByText('11.4')).toBeTruthy();
    expect(within(row).getByText('Open')).toBeTruthy();
    expect(screen.getByTestId('baselines-unusual-count').textContent).toBe('1');
    expect(screen.getByTestId('episodes-count-footer').textContent).toContain('1 of 1 episode');

    expect(mocks.listEpisodes).toHaveBeenCalledWith(
      expect.objectContaining({ include_shadow: false }),
      expect.any(AbortSignal),
    );

    // Open Controls sheet -> toggle Show shadow -> sends include_shadow: true
    fireEvent.click(screen.getByTestId('baselines-controls-btn'));
    const controlsSheet = await screen.findByTestId('baselines-controls-sheet');
    expect(within(controlsSheet).getByTestId('baselines-shadow-count').textContent).toContain('4');
    fireEvent.click(within(controlsSheet).getByTestId('baselines-show-shadow-toggle'));
    await waitFor(() => {
      expect(mocks.listEpisodes).toHaveBeenCalledWith(
        expect.objectContaining({ include_shadow: true }),
        expect.any(AbortSignal),
      );
    });
    fireEvent.click(within(controlsSheet).getAllByRole('button', { name: 'Close' })[0]);

    // Click row -> opens inline right-hand summary card
    const currentRow = await screen.findByTestId('baseline-episode-row');
    fireEvent.click(currentRow);
    const inspector = await screen.findByTestId('episode-inspector-card');
    expect(within(inspector).getByText(SAMPLE_EPISODE.primarySubject)).toBeTruthy();
    expect(within(inspector).getByText('11.4 bits')).toBeTruthy();
    expect(within(inspector).getByText('Yes')).toBeTruthy();
    expect(within(inspector).getByTestId('episode-inspector-baseline').textContent).toBe(
      '3 days (thin)',
    );
    expect(within(inspector).getByText('Unexplained')).toBeTruthy();

    // Open full EpisodeDetailSheet from inline summary card
    fireEvent.click(within(inspector).getByTestId('episode-inspect-full-btn'));
    const sheet = await screen.findByTestId('baseline-episode-detail-sheet');
    expect(within(sheet).getByTestId('coverage-banner-thin')).toBeTruthy();
    expect(within(sheet).getByTestId('episode-pivt-triage')).toBeTruthy();
    expect(within(sheet).getAllByTestId('episode-benign-check-row')).toHaveLength(2);
    await waitFor(() => {
      expect(within(sheet).getByText('iam:AttachRolePolicy')).toBeTruthy();
    });

    // Record human ruling
    fireEvent.change(within(sheet).getByLabelText('Ruling reason'), {
      target: { value: 'Confirmed unauthorized policy attach' },
    });
    fireEvent.click(within(sheet).getByTestId('ruling-true-positive'));
    await waitFor(() => {
      expect(mocks.recordRuling).toHaveBeenCalledWith('ep_01', {
        verdict: 'true_positive',
        reason: 'Confirmed unauthorized policy attach',
      });
    });

    // Draft rule -> replaces Draft rule button with linked rule link
    fireEvent.click(within(sheet).getByTestId('episode-draft-rule'));
    await waitFor(() => {
      expect(mocks.draftRule).toHaveBeenCalledWith('ep_01', { mode: 'staging' });
    });
    expect(await within(sheet).findByTestId('episode-drafted-rule-link')).toBeTruthy();
    expect(within(sheet).queryByTestId('episode-draft-rule')).toBeNull();

    // Open in Search (deviations) emits dotted deviation.subject
    const devSearchHref = within(sheet).getByTestId('episode-search-deviations-link').getAttribute('href') ?? '';
    expect(decodeURIComponent(devSearchHref)).toContain('dataset=deviations');
    expect(decodeURIComponent(devSearchHref)).toContain('deviation.subject=');

    // Promote to case
    fireEvent.click(within(sheet).getByTestId('episode-promote-case'));
    await waitFor(() => {
      expect(mocks.promoteCase).toHaveBeenCalledWith('ep_01', expect.objectContaining({
        title: SAMPLE_EPISODE.title,
        severity: 'high',
      }));
    });
    const caseLink = await within(sheet).findByTestId('episode-case-link');
    expect(caseLink.getAttribute('href')).toBe('/cases/case_99');

    // Open in Rule Editor navigates with dataset=deviations + baselineVersion + query
    fireEvent.click(within(sheet).getByTestId('episode-open-rule-editor'));
    await waitFor(() => {
      expect(lastLocation).toContain('/rules/editor/new?');
      expect(lastLocation).toContain('dataset=deviations');
      expect(lastLocation).toContain('baselineVersion=2');
    });
  });

  it('inspects entity baselines and web/API host routes with inline route inspector in the Baselines tab', async () => {
    renderBaselines('/baselines?tab=baselines');

    fireEvent.change(screen.getByLabelText('Entity subject'), {
      target: { value: 'alice@example.com' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Inspect' }));

    const entityPanel = await screen.findByTestId('entity-baseline-results');
    expect(mocks.getEntityBaseline).toHaveBeenCalledWith(
      'alice@example.com',
      100,
      expect.any(AbortSignal),
    );
    expect(within(entityPanel).getByText('github-enterprise')).toBeTruthy();
    expect(within(entityPanel).getByText('3 / 64')).toBeTruthy();

    // Switch to Web & API routes via Radix Select
    await selectRadixOption(screen.getByLabelText('Baseline explorer mode'), 'Web & API routes');
    fireEvent.change(screen.getByLabelText('Host name'), {
      target: { value: 'api.example.com' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Inspect' }));

    const routesPanel = await screen.findByTestId('host-routes-results');
    expect(mocks.getHostRoutesBaseline).toHaveBeenCalledWith(
      'api.example.com',
      expect.any(AbortSignal),
    );
    expect(within(routesPanel).getByTestId('spa-catch-all-badge')).toBeTruthy();
    const routeRow = within(routesPanel).getByTestId('host-route-row');
    expect(within(routeRow).getByText('/v1/orders/{id}')).toBeTruthy();

    // Click route row -> opens inline right-hand inspector card with full telemetry
    fireEvent.click(routeRow);
    const routeCard = await within(routesPanel).findByTestId('route-inspector-card');
    expect(within(routeCard).getByText('4,120')).toBeTruthy();
    expect(within(routeCard).getByText('cursor, limit')).toBeTruthy();
    expect(within(routeCard).getByText('0.1%')).toBeTruthy();
  });

  it('renders Definitions tab on nano/spool and loads /api/baselines/definitions', async () => {
    renderBaselines('/baselines?tab=definitions');

    const defTab = screen.getByRole('tab', { name: 'Definitions' });
    expect(defTab.getAttribute('aria-selected')).toBe('true');

    expect(await screen.findByTestId('baselines-definitions-tab')).toBeTruthy();
    expect(await screen.findByText('Parent to child process')).toBeTruthy();
    expect(mocks.listDefinitions).toHaveBeenCalledTimes(1);
    expect(mocks.listEpisodes).not.toHaveBeenCalled();
  });

  it('on ClickHouse (continuousBaselines=false) renders ONLY Rarity tab and makes zero /api/baselines calls', () => {
    mocks.capabilities.continuousBaselines = false;
    renderBaselines('/baselines?tab=definitions');

    const tabs = screen.getAllByRole('tab').map((el) => el.textContent?.trim());
    expect(tabs).toEqual(['Rarity']);
    expect(screen.getByTestId('mock-prevalence-content')).toBeTruthy();
    expect(mocks.listEpisodes).not.toHaveBeenCalled();
    expect(mocks.getEpisode).not.toHaveBeenCalled();
    expect(mocks.getEntityBaseline).not.toHaveBeenCalled();
    expect(mocks.getHostRoutesBaseline).not.toHaveBeenCalled();
    expect(mocks.listDefinitions).not.toHaveBeenCalled();
    expect(mocks.getHealth).not.toHaveBeenCalled();
    expect(mocks.listEntityTags).not.toHaveBeenCalled();
    expect(mocks.listChangeWindows).not.toHaveBeenCalled();
    expect(screen.queryByTestId('baselines-controls-btn')).toBeNull();
  });

  it('/prevalence opens directly on the Rarity tab without calling listEpisodes', () => {
    renderBaselines('/prevalence', 'rarity');

    const rarityTab = screen.getByRole('tab', { name: 'Rarity' });
    expect(rarityTab.getAttribute('aria-selected')).toBe('true');
    expect(screen.getByTestId('mock-prevalence-content')).toBeTruthy();
    expect(mocks.listEpisodes).not.toHaveBeenCalled();
  });

  it('disables analyst ruling controls for read-only analysts and enables them with alerts/hunts permissions', async () => {
    mocks.permissions = new Set(['prevalence:view']);
    renderBaselines('/baselines');

    const row = await screen.findByTestId('baseline-episode-row');
    fireEvent.click(row);
    fireEvent.click(await screen.findByTestId('episode-inspect-full-btn'));
    const sheet = await screen.findByTestId('baseline-episode-detail-sheet');

    const tpBtn = within(sheet).getByTestId('ruling-true-positive') as HTMLButtonElement;
    const benignBtn = within(sheet).getByTestId('ruling-benign') as HTMLButtonElement;
    const reviewBtn = within(sheet).getByTestId('ruling-needs-review') as HTMLButtonElement;
    const reasonInput = within(sheet).getByLabelText('Ruling reason') as HTMLInputElement;

    expect(tpBtn.disabled).toBe(true);
    expect(benignBtn.disabled).toBe(true);
    expect(reviewBtn.disabled).toBe(true);
    expect(reasonInput.disabled).toBe(true);

    fireEvent.click(tpBtn);
    expect(mocks.recordRuling).not.toHaveBeenCalled();

    // Verify hunts:manage grants ruling access
    cleanup();
    mocks.permissions = new Set(['prevalence:view', 'hunts:manage']);
    renderBaselines('/baselines');
    fireEvent.click(await screen.findByTestId('baseline-episode-row'));
    fireEvent.click(await screen.findByTestId('episode-inspect-full-btn'));
    const sheet2 = await screen.findByTestId('baseline-episode-detail-sheet');
    expect((within(sheet2).getByTestId('ruling-true-positive') as HTMLButtonElement).disabled).toBe(false);
  });

  it('hides Draft rule when suggestedRuleId is already linked and uses dotted deviation.* fallback query', async () => {
    const linkedEpisode = {
      ...SAMPLE_EPISODE,
      coverage: 'ready' as unknown as typeof SAMPLE_EPISODE.coverage,
      activeDays: 20,
      suggestedRuleId: 'rule_existing',
    };
    mocks.listEpisodes.mockResolvedValue({ ...SAMPLE_LIST, items: [linkedEpisode] });
    mocks.getEpisode.mockResolvedValue({
      ...SAMPLE_DETAIL,
      episode: linkedEpisode,
      recommendedRuleQuery: '',
    });

    renderBaselines('/baselines');
    const row = await screen.findByTestId('baseline-episode-row');
    fireEvent.click(row);
    const inspector = await screen.findByTestId('episode-inspector-card');
    expect(within(inspector).getByTestId('episode-inspector-baseline').textContent).toBe('20 days');

    fireEvent.click(within(inspector).getByTestId('episode-inspect-full-btn'));
    const sheet = await screen.findByTestId('baseline-episode-detail-sheet');
    await waitFor(() => {
      expect(within(sheet).getByTestId('episode-drafted-rule-link')).toBeTruthy();
    });
    expect(within(sheet).queryByTestId('episode-draft-rule')).toBeNull();

    // Fallback query emitted when clicking Open in Rule Editor uses deviation.* fields
    fireEvent.click(within(sheet).getByTestId('episode-open-rule-editor'));
    await waitFor(() => {
      expect(lastLocation).toContain('/rules/editor/new?');
      const params = new URLSearchParams(lastLocation.split('?')[1]);
      expect(params.get('query')).toContain('deviation.subject=');
      expect(params.get('query')).toContain('deviation.surprise_bits>=6');
    });
  });

  it('maps backend coverage="ready" with activeDays=5 to warming summary in inline inspector', async () => {
    const warmingEpisode = {
      ...SAMPLE_EPISODE,
      coverage: 'ready' as unknown as typeof SAMPLE_EPISODE.coverage,
      activeDays: 5,
    };
    mocks.listEpisodes.mockResolvedValue({ ...SAMPLE_LIST, items: [warmingEpisode] });

    renderBaselines('/baselines');
    const row = await screen.findByTestId('baseline-episode-row');
    fireEvent.click(row);
    const inspector = await screen.findByTestId('episode-inspector-card');
    expect(within(inspector).getByTestId('episode-inspector-baseline').textContent).toBe(
      '5 days (warming)',
    );
  });

  it('renders reverse front-door attribution in inline inspector and kill-chain in full sheet for attributed and ambiguous episodes', async () => {
    const attributedEpisode = {
      ...SAMPLE_EPISODE,
      id: 'ep_web_rce',
      title: 'Web-to-EDR RCE on web-shop-07 <- shop.corp.example/uploads/shell.aspx',
      primarySubject: 'web-shop-07',
      primarySubjectKind: 'host',
      families: ['process', 'web_api'],
      frontDoorAttribution: {
        status: 'attributed' as const,
        tier: 'timeseries_phase_lock_ip' as const,
        confidence: 0.96,
        attackerIps: ['198.51.100.77'],
        vhost: 'shop.corp.example',
        route: '/uploads/shell.aspx',
        method: 'POST',
        webWorker: 'w3wp.exe',
        processChain: [
          {
            process: 'cmd.exe',
            parent: 'w3wp.exe',
            cmdline: 'cmd.exe /c whoami',
            tsMs: 1766480000100,
          },
          {
            process: 'whoami.exe',
            parent: 'cmd.exe',
            cmdline: 'whoami /all',
            tsMs: 1766480000250,
          },
        ],
        triggerEventUids: ['cf_evt_1', 'cf_evt_2'],
        triggerSources: ['cloudflare'],
        scannersFiltered: 42,
        evidenceSummary: 'Phase-locked 3 web requests to 3 EDR worker spawns (median lag 95ms).',
      },
    };
    mocks.listEpisodes.mockResolvedValue({ ...SAMPLE_LIST, items: [attributedEpisode] });
    mocks.getEpisode.mockResolvedValue({ ...SAMPLE_DETAIL, episode: attributedEpisode });

    renderBaselines('/baselines');
    const row = await screen.findByTestId('baseline-episode-row');
    expect(within(row).getByText('web-shop-07')).toBeTruthy();
    expect(within(row).getByText('Web-to-EDR RCE')).toBeTruthy();

    fireEvent.click(row);
    const inspector = await screen.findByTestId('episode-inspector-card');
    expect(within(inspector).getByTestId('episode-inspector-correlation').textContent).toContain(
      'shop.corp.example/uploads/shell.aspx',
    );

    fireEvent.click(within(inspector).getByTestId('episode-inspect-full-btn'));
    const sheet = await screen.findByTestId('baseline-episode-detail-sheet');
    const card = within(sheet).getByTestId('episode-front-door-attribution');
    expect(within(card).getByText('198.51.100.77')).toBeTruthy();
    expect(within(card).getByText(/POST shop\.corp\.example\/uploads\/shell\.aspx/)).toBeTruthy();
    expect(within(card).getByText(/web-shop-07 \(w3wp\.exe\)/)).toBeTruthy();
    expect(within(card).getByText('whoami.exe')).toBeTruthy();
    expect(within(card).getByText('96% conf')).toBeTruthy();
    expect(within(card).getByText('42 scanners filtered')).toBeTruthy();

    // Ambiguous fail-closed case surfaces top candidates without picking a single attacker
    cleanup();
    const ambiguousEpisode = {
      ...SAMPLE_EPISODE,
      id: 'ep_web_ambig',
      primarySubject: 'web-login-01',
      primarySubjectKind: 'host',
      frontDoorAttribution: {
        status: 'ambiguous' as const,
        tier: 'none' as const,
        confidence: 0.35,
        attackerIps: [],
        webWorker: 'node',
        processChain: [],
        triggerEventUids: [],
        triggerSources: ['cloudflare'],
        scannersFiltered: 12,
        evidenceSummary: 'Abstained: multiple tied POST /login requests in window.',
        ambiguousCandidates: [
          {
            clientIp: '203.0.113.10',
            vhost: 'auth.corp.example',
            route: '/login',
            method: 'POST',
            lagMs: 80,
            score: 6.2,
          },
          {
            clientIp: '203.0.113.11',
            vhost: 'auth.corp.example',
            route: '/login',
            method: 'POST',
            lagMs: 92,
            score: 6.0,
          },
        ],
      },
    };
    mocks.listEpisodes.mockResolvedValue({ ...SAMPLE_LIST, items: [ambiguousEpisode] });
    mocks.getEpisode.mockResolvedValue({ ...SAMPLE_DETAIL, episode: ambiguousEpisode });

    renderBaselines('/baselines');
    fireEvent.click(await screen.findByTestId('baseline-episode-row'));
    fireEvent.click(await screen.findByTestId('episode-inspect-full-btn'));
    const sheet2 = await screen.findByTestId('baseline-episode-detail-sheet');
    const card2 = within(sheet2).getByTestId('episode-front-door-attribution');
    expect(within(card2).getByText('ambiguous')).toBeTruthy();
    expect(within(card2).getByText('203.0.113.10')).toBeTruthy();
    expect(within(card2).getByText('203.0.113.11')).toBeTruthy();
  });

  it('deep-links directly to ?episode=<id> into inline inspector + full DetailSheet even when not on current page', async () => {
    const deepLinkedEpisode = {
      ...SAMPLE_EPISODE,
      id: 'ep_deep_99',
      title: 'Off-page escalated IAM anomaly',
      primarySubject: 'svc-nightly-backup',
      status: 'escalated' as const,
    };
    // List response intentionally omits `ep_deep_99` to prove direct fetch by ID works.
    mocks.listEpisodes.mockResolvedValue({ ...SAMPLE_LIST, items: [SAMPLE_EPISODE] });
    mocks.getEpisode.mockResolvedValue({
      ...SAMPLE_DETAIL,
      episode: deepLinkedEpisode,
      suggestedMitreTechniques: ['T1078', 'T1098'],
    });

    renderBaselines('/baselines?episode=ep_deep_99');

    const inspector = await screen.findByTestId('episode-inspector-card');
    expect(mocks.getEpisode).toHaveBeenCalledWith('ep_deep_99', expect.any(AbortSignal));
    expect(await within(inspector).findByText('svc-nightly-backup')).toBeTruthy();
    expect(within(inspector).getByText('Off-page escalated IAM anomaly')).toBeTruthy();

    fireEvent.click(within(inspector).getByTestId('episode-inspect-full-btn'));
    const sheet = await screen.findByTestId('baseline-episode-detail-sheet');
    expect(await within(sheet).findByText('Off-page escalated IAM anomaly')).toBeTruthy();
    expect(within(sheet).getByTestId('episode-suggested-mitre').textContent).toContain('T1078, T1098');
  });

  it('renders Enterprise Noise suggestion and submits Mark benign & suppress with selected TTL', async () => {
    mocks.listEpisodes.mockResolvedValue(SAMPLE_LIST);
    mocks.getEpisode.mockResolvedValue({
      ...SAMPLE_DETAIL,
      proposedSuppression: {
        noiseCategory: 'vuln_scanner',
        reason: 'Weekly Qualys vulnerability scanner sweep',
        ttlDays: 30,
        entityValue: SAMPLE_EPISODE.primarySubject,
      },
    });
    mocks.recordRuling.mockResolvedValue({
      episodeId: SAMPLE_EPISODE.id,
      status: 'dismissed',
      verdict: 'benign',
      suppressionId: 'sup_01',
    });

    renderBaselines('/baselines?episode=ep_01');
    fireEvent.click(await screen.findByTestId('episode-inspect-full-btn'));
    const sheet = await screen.findByTestId('baseline-episode-detail-sheet');

    const suggestion = await within(sheet).findByTestId('episode-enterprise-noise-suggestion');
    expect(suggestion.textContent).toContain('vuln scanner');
    expect(suggestion.textContent).toContain('Weekly Qualys vulnerability scanner sweep');

    const reasonInput = within(sheet).getByLabelText('Ruling reason') as HTMLInputElement;
    await waitFor(() => {
      expect(reasonInput.value).toBe('Weekly Qualys vulnerability scanner sweep');
    });

    // Switch TTL from 30d to 90d and submit Mark benign & suppress.
    fireEvent.click(within(sheet).getByTestId('suppression-ttl-90d'));
    const suppressBtn = within(sheet).getByTestId('ruling-benign-suppress');
    expect(suppressBtn.textContent).toContain('90d');
    fireEvent.click(suppressBtn);

    await waitFor(() => {
      expect(mocks.recordRuling).toHaveBeenCalledWith(SAMPLE_EPISODE.id, {
        verdict: 'benign',
        reason: 'Weekly Qualys vulnerability scanner sweep',
        createSuppression: true,
        suppressionTtlDays: 90,
        suppressionReason: 'Weekly Qualys vulnerability scanner sweep',
        noiseCategory: 'vuln_scanner',
      });
    });
  });

  it('renders compact calibration notice, inline inspector metadata, Controls calibration summary, one-click Move to shadow, and auto-handled filter', async () => {
    mocks.getHealth.mockResolvedValue({
      windowDays: 30,
      overall: {
        confirmed: 12,
        benignFp: 4,
        precisionAtEscalation: 0.75,
        wilsonLowerBound: 0.51,
        totalEscalated: 16,
        totalTriaged: 40,
        totalAutoSuppressed: 5,
        escalationRate: 0.4,
        abstainRate: 0.1,
      },
      byRelation: [
        {
          relation: 'network.host_destination',
          definitionName: 'Host destination',
          origin: 'builtin',
          channelId: null,
          family: 'network',
          shadow: false,
          enabled: true,
          confirmed: 0,
          benignFp: 10,
          ruledTotal: 10,
          autoSuppressedCount: 3,
          precision: 0,
          wilsonLowerBound: 0,
          wilsonUpperBound: 0.2775,
          singleRelationRulings: 10,
          noisy: true,
          recommendedShadowDemotion: true,
          recommendedAction: 'move_to_shadow',
        },
        {
          relation: 'process.host_process',
          definitionName: 'Host process',
          origin: 'builtin',
          channelId: null,
          family: 'process',
          shadow: false,
          enabled: true,
          confirmed: 1,
          benignFp: 5,
          ruledTotal: 6,
          autoSuppressedCount: 0,
          precision: 0.1667,
          wilsonLowerBound: 0.03,
          wilsonUpperBound: 0.56,
          singleRelationRulings: 6,
          noisy: true,
          recommendedShadowDemotion: false,
          recommendedAction: 'tune',
        },
      ],
      byPack: [],
      noisyEntities: [
        {
          primarySubject: 'scanner-01.corp',
          primarySubjectKind: 'host',
          tier: 'standard',
          cohort: 'scanners',
          confirmed: 0,
          benignFp: 4,
          autoSuppressedCount: 2,
          precision: 0,
        },
      ],
      activeChangeWindowsCount: 2,
      activeAgentSuppressionsCount: 3,
    });
    mocks.updateDefinition.mockResolvedValue({
      ...SAMPLE_DEFINITIONS.items[0],
      slug: 'network.host_destination',
      shadow: true,
    });
    mocks.listEpisodes.mockResolvedValue({
      ...SAMPLE_LIST,
      items: [
        {
          ...SAMPLE_EPISODE,
          entityTier: 'tier0',
          entityCohort: 'domain-controllers',
          fusedSignalCount: 2,
          autoSuppressedByAi: true,
        },
      ],
    });

    renderBaselines('/baselines');

    const banner = await screen.findByTestId('baselines-noisy-health-banner');
    expect(banner.textContent).toContain('network.host_destination');
    expect(banner.textContent).toContain('0%');
    expect(banner.textContent).toContain('0/10');
    // Low-sample raw noisy relation (recommendedShadowDemotion=false) must NOT trigger shadow demotion notice.
    expect(banner.textContent).not.toContain('process.host_process');

    // Calm row shows Auto-handled status text; inline inspector card displays Tier-0, cohort, and fused signals
    const row = await screen.findByTestId('baseline-episode-row');
    expect(within(row).getByText('Auto-handled')).toBeTruthy();
    fireEvent.click(row);
    const inspector = await screen.findByTestId('episode-inspector-card');
    expect(within(inspector).getByTestId('episode-inspector-tier').textContent).toBe('Tier-0');
    expect(within(inspector).getByTestId('episode-inspector-cohort').textContent).toBe(
      'domain-controllers',
    );
    expect(within(inspector).getByTestId('episode-inspector-fused').textContent).toBe('2 signals');

    // One-click Move to shadow calls PATCH /api/baselines/definitions/{slug}
    fireEvent.click(within(banner).getByTestId('noisy-move-shadow-network.host_destination'));
    await waitFor(() => {
      expect(mocks.updateDefinition).toHaveBeenCalledWith('network.host_destination', {
        shadow: true,
      });
    });

    // Open Controls sheet -> verify 30d precision, Auto-handled count, Suppressions link, and active change windows
    fireEvent.click(screen.getByTestId('baselines-controls-btn'));
    const controlsSheet = await screen.findByTestId('baselines-controls-sheet');
    expect(within(controlsSheet).getByTestId('baselines-health-precision').textContent).toContain(
      '75%',
    );
    expect(
      within(controlsSheet).getByTestId('controls-unified-suppressions-link').getAttribute('href'),
    ).toBe('/hunts/knowledge?tab=suppressions');
    expect(
      within(controlsSheet).getByTestId('baselines-active-windows-count').textContent,
    ).toContain('2');

    // Clicking Auto-handled by pivt filters episodes to status=auto_suppressed
    fireEvent.click(within(controlsSheet).getByTestId('baselines-auto-handled-filter'));
    await waitFor(() => {
      expect(mocks.listEpisodes).toHaveBeenCalledWith(
        expect.objectContaining({ status: 'auto_suppressed' }),
        expect.any(AbortSignal),
      );
    });
  });

  it('renders EpisodeDetailSheet Tier-0, cohort, auto-handled link, calibration rulings, active verification, and fused signals', async () => {
    const enrichedEpisode = {
      ...SAMPLE_EPISODE,
      entityTier: 'tier0',
      entityCohort: 'payments-prod',
      fusedSignalCount: 1,
      autoSuppressedByAi: true,
      benignChecks: [
        {
          checkType: 'agent_suppression' as const,
          outcome: 'confirmed' as const,
          summary: 'Matched frozen relation::object policy',
          checkedAt: '2026-12-24T10:00:00Z',
        },
      ],
    };
    mocks.listEpisodes.mockResolvedValue({ ...SAMPLE_LIST, items: [enrichedEpisode] });
    mocks.getEpisode.mockResolvedValue({
      ...SAMPLE_DETAIL,
      episode: enrichedEpisode,
      entityTier: 'tier0',
      entityCohort: 'payments-prod',
      calibrationRulingsUsed: 7,
      agentSuppressionId: 'sup_agent_42',
      activeVerificationSteps: [
        {
          kind: 'peer_cohort_check',
          status: 'ok',
          rows_returned: 12,
          duration_ms: 48,
          summary: '12 cohort hosts ran identical updater',
        },
      ],
      fusedSignals: [
        {
          ruleId: 'rule_weak_1',
          ruleName: 'Weak cloud console sign-in',
          severity: 'low',
          eventUid: 'evt_fused_9',
          sourceType: 'aws_cloudtrail',
          matchedAt: '2026-12-24T09:50:00Z',
        },
      ],
    });

    renderBaselines('/baselines?episode=ep_01');
    fireEvent.click(await screen.findByTestId('episode-inspect-full-btn'));
    const sheet = await screen.findByTestId('baseline-episode-detail-sheet');

    expect(await within(sheet).findByTestId('episode-detail-tier0-badge')).toBeTruthy();
    expect(within(sheet).getByTestId('episode-detail-cohort-chip').textContent).toBe(
      'payments-prod',
    );
    const supLink = within(sheet).getByTestId('episode-detail-suppression-link');
    expect(supLink.getAttribute('href')).toBe('/hunts/knowledge?tab=suppressions&q=sup_agent_42');

    expect(within(sheet).getByTestId('episode-calibration-rulings').textContent).toContain(
      'Calibration: 7 prior rulings',
    );

    // Expand collapsible active verification checks
    const toggle = within(sheet).getByTestId('episode-active-verification-toggle');
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    const step = within(sheet).getByTestId('episode-active-verification-step');
    expect(step.textContent).toContain('peer_cohort_check');
    expect(step.textContent).toContain('12 rows');

    // Fused detection signals list
    const fused = within(sheet).getByTestId('episode-fused-signals');
    expect(fused.textContent).toContain('Weak cloud console sign-in');
    expect(fused.textContent).toContain('evt_fused_9');

    // agent_suppression benign check label
    expect(sheet.textContent).toContain('Auto-suppressed by pivt');
  });

  it('opens Controls sheet to manage Tier-0/Cohorts, Change Windows, and link to Unified Suppressions', async () => {
    renderBaselines('/baselines');

    fireEvent.click(screen.getByTestId('baselines-controls-btn'));
    const sheet = await screen.findByTestId('baselines-controls-sheet');

    // Link to unified suppressions
    expect(within(sheet).getByTestId('controls-unified-suppressions-link').getAttribute('href')).toBe(
      '/hunts/knowledge?tab=suppressions',
    );

    // Existing tag & change window rows render
    expect(await within(sheet).findByText('dc-01.corp.local')).toBeTruthy();
    expect(await within(sheet).findByText('K8s control plane patch')).toBeTruthy();

    // Upsert a new Tier-0 entity tag
    fireEvent.change(within(sheet).getByLabelText('Entity value'), {
      target: { value: 'vault-01.corp.local' },
    });
    fireEvent.change(within(sheet).getByLabelText('Cohort'), {
      target: { value: 'secrets-prod' },
    });
    fireEvent.click(within(sheet).getByTestId('controls-add-tag-btn'));
    await waitFor(() => {
      expect(mocks.upsertEntityTag).toHaveBeenCalledWith(
        expect.objectContaining({
          entityKind: 'host',
          entityValue: 'vault-01.corp.local',
          tier: 'tier0',
          cohort: 'secrets-prod',
        }),
      );
    });

    // Delete existing entity tag
    fireEvent.click(within(sheet).getByTestId('controls-delete-tag-tag_01'));
    await waitFor(() => {
      expect(mocks.deleteEntityTag).toHaveBeenCalledWith('tag_01');
    });

    // Schedule a change window
    fireEvent.change(within(sheet).getByLabelText('Title'), {
      target: { value: 'Monthly OS patch wave' },
    });
    fireEvent.click(within(sheet).getByTestId('controls-add-window-btn'));
    await waitFor(() => {
      expect(mocks.createChangeWindow).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Monthly OS patch wave',
          windowKind: 'change',
          scopeKind: 'tenant',
          scopeValue: '*',
        }),
      );
    });

    // Cancel existing change window
    fireEvent.click(within(sheet).getByTestId('controls-cancel-window-win_01'));
    await waitFor(() => {
      expect(mocks.cancelChangeWindow).toHaveBeenCalledWith('win_01');
    });

    // Verify styled Radix dropdowns update entity tag kind/tier and change window kind/scope
    await selectRadixOption(within(sheet).getByLabelText('Kind'), 'User');
    await selectRadixOption(within(sheet).getByLabelText('Tier'), 'Tier-1 (elevated)');
    fireEvent.change(within(sheet).getByLabelText('Entity value'), {
      target: { value: 'ops-admin@corp.io' },
    });
    fireEvent.click(within(sheet).getByTestId('controls-add-tag-btn'));
    await waitFor(() => {
      expect(mocks.upsertEntityTag).toHaveBeenCalledWith(
        expect.objectContaining({
          entityKind: 'user',
          entityValue: 'ops-admin@corp.io',
          tier: 'tier1',
        }),
      );
    });

    await selectRadixOption(within(sheet).getByLabelText('Window kind'), 'Deploy');
    await selectRadixOption(within(sheet).getByLabelText('Scope'), 'Cohort');
    fireEvent.change(within(sheet).getByLabelText('Scope value'), {
      target: { value: 'payments-prod' },
    });
    fireEvent.change(within(sheet).getByLabelText('Title'), {
      target: { value: 'Payments release wave' },
    });
    fireEvent.click(within(sheet).getByTestId('controls-add-window-btn'));
    await waitFor(() => {
      expect(mocks.createChangeWindow).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Payments release wave',
          windowKind: 'deploy',
          scopeKind: 'cohort',
          scopeValue: 'payments-prod',
        }),
      );
    });
  });

  it('filters unusual episodes using the styled Radix Family, Status, and Time window dropdowns', async () => {
    renderBaselines('/baselines');
    await screen.findByTestId('baseline-episode-row');

    const familyTrigger = screen.getByLabelText('Signal family filter');
    expect(familyTrigger.getAttribute('role')).toBe('combobox');
    await selectRadixOption(familyTrigger, 'Cloud & IAM');

    const statusTrigger = screen.getByLabelText('Status filter');
    expect(statusTrigger.getAttribute('role')).toBe('combobox');
    await selectRadixOption(statusTrigger, 'Escalated');

    const windowTrigger = screen.getByLabelText('Time window');
    expect(windowTrigger.getAttribute('role')).toBe('combobox');
    await selectRadixOption(windowTrigger, 'Last 24h');

    await waitFor(() => {
      expect(mocks.listEpisodes).toHaveBeenCalledWith(
        expect.objectContaining({ family: 'cloud_iam', status: 'escalated', window_hours: 24 }),
        expect.any(AbortSignal),
      );
    });
  });

  it('groups episodes by subject and supports stepping through grouped episodes in the inline inspector card', async () => {
    const epLead = {
      ...SAMPLE_EPISODE,
      id: 'ep_jdoe_1',
      title: 'Privileged identity deviation on jdoe@corp.example (auth.user_asn)',
      primarySubject: 'jdoe@corp.example',
      families: ['identity'],
      maxSurpriseBits: 40.0,
      status: 'escalated' as const,
      coverage: 'established' as const,
      activeDays: 19,
    };
    const epSecond = {
      ...SAMPLE_EPISODE,
      id: 'ep_jdoe_2',
      title: 'Privileged process deviation on jdoe@corp.example (process.host_process)',
      primarySubject: 'jdoe@corp.example',
      families: ['process'],
      maxSurpriseBits: 12.5,
      status: 'open' as const,
      coverage: 'established' as const,
      activeDays: 19,
    };
    const epResolved = {
      ...SAMPLE_EPISODE,
      id: 'ep_backup',
      title: 'Privileged cloud_iam deviation on backup (cloud.privileged_op)',
      primarySubject: 'backup',
      families: ['cloud_iam'],
      maxSurpriseBits: 19.9,
      status: 'resolved' as const,
      coverage: 'established' as const,
      activeDays: 14,
    };
    mocks.listEpisodes.mockResolvedValue({
      ...SAMPLE_LIST,
      items: [epLead, epSecond, epResolved],
      total: 3,
    });

    renderBaselines('/baselines');
    const rows = await screen.findAllByTestId('baseline-episode-row');
    expect(rows).toHaveLength(2);

    expect(within(rows[0]).getByText('jdoe@corp.example')).toBeTruthy();
    expect(within(rows[0]).getByTestId('episode-group-count').textContent).toBe('2 episodes');
    expect(within(rows[0]).getByText('Privileged identity')).toBeTruthy();
    expect(within(rows[0]).getByText('40.0')).toBeTruthy();
    expect(within(rows[0]).getByText('Escalated')).toBeTruthy();

    expect(within(rows[1]).getByText('backup')).toBeTruthy();
    expect(within(rows[1]).getByText('Privileged cloud & IAM')).toBeTruthy();
    expect(within(rows[1]).getByText('Resolved')).toBeTruthy();
    expect(screen.getByTestId('episodes-count-footer').textContent).toContain('3 of 3 episodes');

    fireEvent.click(rows[0]);
    const inspector = await screen.findByTestId('episode-inspector-card');
    expect(within(inspector).getByTestId('episode-group-switcher').textContent).toContain(
      'Episode 1 of 2',
    );
    expect(within(inspector).getByText('40.0 bits')).toBeTruthy();

    fireEvent.click(within(inspector).getByLabelText('Next episode for subject'));
    expect(within(inspector).getByTestId('episode-group-switcher').textContent).toContain(
      'Episode 2 of 2',
    );
    expect(within(inspector).getByText('12.5 bits')).toBeTruthy();
    expect(within(inspector).getByText('Privileged process')).toBeTruthy();
  });
});
