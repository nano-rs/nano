// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6202: LogSourceDetail VRL Editor tab integration tests:
 * - Read-only viewer (`Live, read only`, `Validate`, `Edit VRL`, no draft footer)
 * - Draft mode (`Draft, not live`, `Changes` / `Whole file` diff toggle, sticky draft footer)
 * - `Review and deploy` opens the OCSF-gated Publish dialog preserving NAN-6201 invariants
 * - No embedded pivt tab; registers live parser context in `usePivtPage`
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { LogSource } from '@/lib/api';
import type { PivtPageRegistration } from '@/contexts/pivt-page';

const mocks = vi.hoisted(() => ({
  hasDraft: false,
  activeParserVrl: '.class_uid = 0',
  parserVrl: 'src = { "ip": "0.0.0.0" }\n.class_uid = 6003',
  ocsfAttestationStatus: 'stale' as 'none' | 'stale' | 'current',
  validatingVrl: false,
  refetch: vi.fn().mockResolvedValue(undefined),
  refetchDraftStatus: vi.fn().mockResolvedValue(undefined),
  refetchVersions: vi.fn(),
  refetchHealth: vi.fn(),
  refetchDeployments: vi.fn(),
  updateLogSource: vi.fn(),
  validateVrl: vi.fn(),
  validateLogSource: vi.fn(),
  publishLogSource: vi.fn(),
  discardDraft: vi.fn(),
  getLogSourceDraftStatus: vi.fn(),
  testVrlLive: vi.fn(),
  testVrl: vi.fn(),
  forgeSamples: vi.fn(),
  forgeSynth: vi.fn(),
  sourceOverrides: {} as Partial<LogSource>,
  toast: vi.fn(),
  lastPivtRegistration: null as PivtPageRegistration | null,
}));

function makeSource(): LogSource {
  return {
    id: 'lsrc_gcp_1',
    name: 'GCP Logging',
    namespace: 'default',
    timezone: 'UTC',
    source_type: 'gcp_logging',
    match_values: ['gcp_logging'],
    parser_vrl: mocks.parserVrl,
    validated: true,
    deployed: true,
    deployed_at: '2026-12-26T10:00:00Z',
    first_deployed_at: '2026-12-20T10:00:00Z',
    enabled: true,
    lifecycle_status: 'active',
    stale_alert_enabled: false,
    stale_threshold_minutes: 60,
    source_parser_linked: false,
    created_at: '2026-12-20T10:00:00Z',
    updated_at: '2026-12-26T12:00:00Z',
    ...mocks.sourceOverrides,
  };
}

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/hooks/use-deploy-job', () => ({ useDeployJob: () => null }));
vi.mock('@/hooks/use-vrl-draft-guard', () => ({
  useVrlDraftGuard: () => ({ restorable: null, clear: vi.fn(), dismissRestorable: vi.fn() }),
}));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));
vi.mock('@/contexts/pivt-page', () => ({
  definePivtAction: (x: unknown) => x,
  usePivtPage: (reg: PivtPageRegistration) => {
    mocks.lastPivtRegistration = reg;
  },
}));
vi.mock('@/components/editor', () => ({
  VrlEditor: ({
    value,
    onChange,
    highlightedLine,
    className,
  }: {
    value: string;
    onChange: (v: string) => void;
    highlightedLine?: number | null;
    className?: string;
  }) => (
    <textarea
      data-testid="mock-vrl-editor"
      data-highlighted-line={highlightedLine ?? ''}
      className={className}
      value={value}
      onChange={(e) => onChange(e.target.value)}
    />
  ),
}));
vi.mock('@/hooks/use-api', () => ({
  useLogSource: () => ({ data: makeSource(), loading: false, refetch: mocks.refetch }),
  useLogSourceDeployments: () => ({ data: [], refetch: mocks.refetchDeployments }),
  useLogSourceHealth: () => ({
    data: { total_events: 100, parse_success_rate_24h: 0.22, parse_errors_24h: 0 },
    refetch: mocks.refetchHealth,
  }),
  useLogSourceDraftStatus: () => ({
    data: {
      ...makeSource(),
      has_draft_changes: mocks.hasDraft,
      active_version_number: 1,
      active_parser_vrl: mocks.activeParserVrl,
      ocsf_attestation: { status: mocks.ocsfAttestationStatus },
    },
    refetch: mocks.refetchDraftStatus,
  }),
  useLogSourceVersions: () => ({ data: [], refetch: mocks.refetchVersions }),
  useUpdateLogSource: () => ({ mutate: mocks.updateLogSource, loading: false }),
  useToggleLogSource: () => ({ mutate: vi.fn(), loading: false }),
  useValidateLogSource: () => ({ mutate: mocks.validateLogSource, loading: false }),
  useValidateLogSourceVrl: () => ({ mutate: mocks.validateVrl, loading: mocks.validatingVrl }),
  useDeployLogSource: () => ({ mutate: vi.fn(), loading: false }),
  useUndeployLogSource: () => ({ mutate: vi.fn(), loading: false }),
  usePublishLogSource: () => ({ mutate: mocks.publishLogSource, loading: false }),
  useDiscardLogSourceDraft: () => ({ mutate: mocks.discardDraft, loading: false }),
  useTestLogSourceVrl: () => ({ mutate: mocks.testVrl, loading: false }),
  useTestLogSourceVrlLive: () => ({ mutate: mocks.testVrlLive, loading: false }),
}));
vi.mock('@/lib/api', () => ({
  ApiClientError: class extends Error {
    status = 500;
  },
  api: {
    search: vi.fn().mockResolvedValue({ results: [], total_count: 0, execution_time_ms: 1, fields: [] }),
    listSourceConfigs: vi.fn().mockResolvedValue([]),
    listRoutingRules: vi.fn().mockResolvedValue([]),
    getDeliveryStatus: vi.fn(),
    getLogSourceDraftStatus: mocks.getLogSourceDraftStatus,
    logSourceConnect: {
      getStatus: vi.fn().mockResolvedValue({
        source_id: 'lsrc_gcp_1',
        route_key: 'gcp_logging',
        state: 'receiving',
        enabled: true,
        deployed: true,
        lifecycle_status: 'active',
        push_capable: true,
        events_24h: 120,
        active_tokens: 1,
        tokens: [],
      }),
    },
    logSourceBackparse: {
      getStatus: vi.fn().mockResolvedValue(null),
      start: vi.fn(),
      cancel: vi.fn(),
    },
    parsersForge: {
      samples: mocks.forgeSamples,
      synth: mocks.forgeSynth,
    },
  },
}));

import { LogSourceDetail } from './LogSourceDetail';

function renderVrlTab() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/ingestion/log-sources/lsrc_gcp_1?tab=vrl']}>
        <Routes>
          <Route path="/ingestion/log-sources/:id" element={<LogSourceDetail />} />
        </Routes>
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
  Element.prototype.scrollIntoView ??= () => {};
  vi.clearAllMocks();
  mocks.hasDraft = false;
  mocks.activeParserVrl = 'src = { "ip": "0.0.0.0" }\n.class_uid = 6003';
  mocks.parserVrl = 'src = { "ip": "0.0.0.0" }\n.class_uid = 6003';
  mocks.ocsfAttestationStatus = 'stale';
  mocks.validatingVrl = false;
  mocks.sourceOverrides = {};
  mocks.validateVrl.mockResolvedValue({ valid: true, errors: [], diagnostics: [] });
  mocks.updateLogSource.mockResolvedValue(makeSource());
  mocks.getLogSourceDraftStatus.mockImplementation(async () => ({
    ...makeSource(),
    has_draft_changes: true,
    active_version_number: 1,
    active_parser_vrl: mocks.activeParserVrl,
    ocsf_attestation: { status: 'stale' },
  }));
});

afterEach(cleanup);

describe('LogSourceDetail VRL Editor tab redesign (NAN-6202)', () => {
  it('renders Live read-only viewer by default and switches to Draft + Changes diff + sticky footer on Edit VRL', async () => {
    renderVrlTab();

    expect(screen.getByTestId('vrl-editor-status').textContent).toBe('Live, read only');
    expect(screen.getByTestId('vrl-readonly-viewer')).toBeTruthy();
    expect(screen.queryByTestId('vrl-draft-footer')).toBeNull();

    // Only Parsed events + Diagnostics tabs exist (no embedded pivt tab).
    const tabs = screen.getAllByRole('tab');
    expect(tabs.map((t) => t.textContent?.replace(/\d+$/, '').trim())).toEqual([
      'Parsed events',
      'Diagnostics',
    ]);

    // Click Edit VRL -> enters Draft mode with Changes / Whole file toggle and sticky footer
    fireEvent.click(screen.getByTestId('vrl-edit-btn'));
    expect(screen.getByTestId('vrl-editor-status').textContent).toBe('Draft, not live');
    expect(screen.getByTestId('vrl-draft-footer')).toBeTruthy();

    // Edit VRL content and switch to Changes diff view
    fireEvent.change(screen.getByTestId('mock-vrl-editor'), {
      target: { value: 'src = { "ip": "0.0.0.0" }\n.class_uid = 6002\n.app.name = "Auth service"' },
    });
    fireEvent.click(screen.getByTestId('vrl-view-changes-btn'));

    const diffView = screen.getByTestId('vrl-changes-diff-view');
    expect(diffView.textContent).toContain('.class_uid = 6002');
    expect(diffView.textContent).toContain('.app.name = "Auth service"');

    // Click Diagnostics -> Show line 1 -> automatically switches back from Changes to Whole file and highlights line 1
    fireEvent.click(screen.getByTestId('parser-panel-tab-diag'));
    fireEvent.click(await screen.findByTestId('diag-show-line-1'));
    expect(screen.getByTestId('mock-vrl-editor').getAttribute('data-highlighted-line')).toBe('1');
  });

  it('validates, saves draft, and opens the OCSF-gated Publish dialog on Review and deploy', async () => {
    renderVrlTab();

    fireEvent.click(screen.getByTestId('vrl-edit-btn'));
    fireEvent.change(screen.getByTestId('mock-vrl-editor'), {
      target: { value: '.class_uid = 6002' },
    });

    fireEvent.click(screen.getByTestId('vrl-review-deploy-btn'));

    await waitFor(() =>
      expect(mocks.updateLogSource).toHaveBeenCalledWith({
        id: 'lsrc_gcp_1',
        data: {
          parser_vrl: '.class_uid = 6002',
          expected_updated_at: '2026-12-26T12:00:00Z',
        },
      }),
    );

    const dialog = await screen.findByRole('alertdialog');
    expect(dialog.textContent).toContain('Publish log source?');
    // NAN-6201 OCSF gate remains enforced (Publish disabled until sample loaded/pasted).
    expect((within(dialog).getByRole('button', { name: 'Publish' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('registers live parse health and fetched unmatched samples in usePivtPage for global pivt chat', async () => {
    mocks.testVrlLive.mockResolvedValueOnce([
      {
        input: '2026/12/26 [watchdog] endpoint=Auth service; success=true',
        new_parse: {
          input: '2026/12/26 [watchdog] endpoint=Auth service; success=true',
          success: true,
          output: { class_uid: 0, class_name: 'Base Event' },
        },
      },
    ]);

    renderVrlTab();

    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe('1 event, did not match a rule'),
    );

    const ctx = mocks.lastPivtRegistration?.getContext();
    expect(ctx?.facts).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'parsed (24h)', value: '22.00%' }),
        expect.objectContaining({ label: 'test lab', value: '1 event, did not match a rule' }),
      ]),
    );
    expect(ctx?.data).toMatchObject({
      test_lab: {
        total: 1,
        matched: 0,
        fallback: 1,
        unmatched_samples: ['2026/12/26 [watchdog] endpoint=Auth service; success=true'],
      },
    });
  });

  it('asks for confirmation before discarding unsaved local edits (P2-3) and keeps VrlEditor mounted across Changes toggles (P3-4)', async () => {
    renderVrlTab();

    fireEvent.click(screen.getByTestId('vrl-edit-btn'));
    const editor = screen.getByTestId('mock-vrl-editor');
    fireEvent.change(editor, { target: { value: '.class_uid = 6002' } });

    // Toggling Changes hides VrlEditor via CSS rather than unmounting it (preserves undo history).
    fireEvent.click(screen.getByTestId('vrl-view-changes-btn'));
    expect(screen.getByTestId('mock-vrl-editor')).toBe(editor);
    expect(editor.className).toContain('hidden');
    fireEvent.click(screen.getByTestId('vrl-view-whole-btn'));
    expect(editor.className).not.toContain('hidden');

    // Clicking Discard draft with unsaved edits opens confirmation dialog even when !hasDraft.
    fireEvent.click(screen.getByTestId('vrl-discard-draft-btn'));
    const dialog = await screen.findByRole('alertdialog');
    expect(dialog.textContent).toContain('Discard your unsaved VRL editor changes?');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Discard draft' }));

    await waitFor(() =>
      expect(screen.getByTestId('vrl-editor-status').textContent).toBe('Live, read only'),
    );
    // Local-only discard must NOT hit the server discard-draft endpoint.
    expect(mocks.discardDraft).not.toHaveBeenCalled();
  });

  it('fails closed in Review and deploy when refreshing draft status fails (P2-8)', async () => {
    mocks.ocsfAttestationStatus = 'current';
    mocks.getLogSourceDraftStatus.mockRejectedValueOnce(new Error('network timeout'));

    renderVrlTab();
    fireEvent.click(screen.getByTestId('vrl-edit-btn'));
    fireEvent.change(screen.getByTestId('mock-vrl-editor'), {
      target: { value: '.class_uid = 6002' },
    });

    fireEvent.click(screen.getByTestId('vrl-review-deploy-btn'));

    await waitFor(() =>
      expect(mocks.toast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Could not prepare deployment',
          variant: 'destructive',
        }),
      ),
    );
    // Publish dialog must NOT open with stale `ocsf_attestation: 'current'`.
    expect(screen.queryByRole('alertdialog')).toBeNull();
  });

  it('disables Validate, Save draft, and Review and deploy while useValidateLogSourceVrl is loading (P1-5)', () => {
    mocks.validatingVrl = true;
    renderVrlTab();

    fireEvent.click(screen.getByTestId('vrl-edit-btn'));
    fireEvent.change(screen.getByTestId('mock-vrl-editor'), {
      target: { value: '.class_uid = 6002' },
    });

    expect((screen.getByTestId('vrl-validate-btn') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('vrl-save-draft-btn') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('vrl-review-deploy-btn') as HTMLButtonElement).disabled).toBe(true);
  });

  it('resets VRL editing state when navigating to a different log source :id (P2-4)', async () => {
    function NavButton() {
      const navigate = useNavigate();
      return (
        <button
          type="button"
          data-testid="nav-to-source-b"
          onClick={() => navigate('/ingestion/log-sources/lsrc_other_2?tab=vrl')}
        >
          Go to B
        </button>
      );
    }
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/ingestion/log-sources/lsrc_gcp_1?tab=vrl']}>
          <NavButton />
          <Routes>
            <Route path="/ingestion/log-sources/:id" element={<LogSourceDetail />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    // Enter edit mode on Source A and type unsaved VRL
    fireEvent.click(screen.getByTestId('vrl-edit-btn'));
    fireEvent.change(screen.getByTestId('mock-vrl-editor'), {
      target: { value: '.class_uid = 9999 # source A draft' },
    });
    expect(screen.getByTestId('vrl-editor-status').textContent).toBe('Draft, not live');

    // Navigate to Source B -> editing state resets cleanly to read-only
    fireEvent.click(screen.getByTestId('nav-to-source-b'));
    await waitFor(() =>
      expect(screen.getByTestId('vrl-editor-status').textContent).toBe('Live, read only'),
    );
    expect(screen.queryByTestId('mock-vrl-editor')).toBeNull();
  });

  it('awaits refetch and refetchDraftStatus before exiting edit mode on Save draft (R2-P2-1)', async () => {
    let resolveDraftRefetch!: () => void;
    mocks.refetchDraftStatus.mockImplementationOnce(
      () =>
        new Promise<void>((resolve) => {
          resolveDraftRefetch = () => {
            mocks.hasDraft = true;
            resolve();
          };
        }),
    );

    renderVrlTab();
    fireEvent.click(screen.getByTestId('vrl-edit-btn'));
    fireEvent.change(screen.getByTestId('mock-vrl-editor'), {
      target: { value: '.class_uid = 6002' },
    });

    fireEvent.click(screen.getByTestId('vrl-save-draft-btn'));
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save changes' }));

    await waitFor(() => expect(mocks.updateLogSource).toHaveBeenCalled());
    // While refetchDraftStatus is still pending, stay in edit mode (no flicker to Live, read only)
    expect(screen.getByTestId('vrl-editor-status').textContent).toBe('Draft, not live');
    expect(screen.getByTestId('vrl-save-draft-btn')).toBeTruthy();

    resolveDraftRefetch();
    await waitFor(() => expect(screen.queryByTestId('vrl-save-draft-btn')).toBeNull());
    // Once refetch resolves, edit mode closes cleanly while staying in Draft state with Review and deploy mounted.
    expect(screen.getByTestId('vrl-editor-status').textContent).toBe('Draft, not live');
    expect(screen.getByTestId('vrl-review-deploy-btn')).toBeTruthy();
  });

  it('runs in-editor Fix with etch into Draft Changes diff view, auto-recompares, and never auto-saves or auto-publishes (NAN-6204)', async () => {
    const matchedInput = '{"protoPayload":{"methodName":"storage.buckets.update"}}';
    const fallbackInput = '2026/12/26 14:31:21 [watchdog.executeEndpoint] endpoint=Auth service; success=true';
    const matchedParse = {
      input: matchedInput,
      success: true,
      output: {
        class_uid: 6003,
        class_name: 'API Activity',
        category_uid: 6,
        api: { operation: 'storage.buckets.update' },
      },
      schema_validation: { valid: true, schema_version: '1.10.0', errors: [], warnings: [] },
    };
    const fallbackParse = {
      input: fallbackInput,
      success: true,
      output: {
        class_uid: 0,
        class_name: 'Base Event',
        category_uid: 0,
      },
      schema_validation: { valid: true, schema_version: '1.10.0', errors: [], warnings: [] },
    };
    const fixedParse = {
      input: fallbackInput,
      success: true,
      output: {
        class_uid: 6002,
        class_name: 'Application Lifecycle',
        category_uid: 6,
        app: { name: 'Auth service' },
      },
      schema_validation: { valid: true, schema_version: '1.10.0', errors: [], warnings: [] },
    };

    mocks.testVrlLive
      .mockResolvedValueOnce([
        { input: fallbackInput, new_parse: fallbackParse },
        { input: matchedInput, new_parse: matchedParse },
      ])
      .mockResolvedValueOnce([
        { input: fallbackInput, new_parse: fixedParse, current_parse: fallbackParse },
        { input: matchedInput, new_parse: matchedParse, current_parse: matchedParse },
      ]);

    const draftedVrl = 'src = { "ip": "0.0.0.0" }\n.class_uid = 6002\n.app.name = "Auth service"';
    mocks.forgeSynth.mockResolvedValueOnce({
      promoted: false,
      parser_name: 'gcp_logging_ocsf',
      source_type: 'gcp_logging',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:gcp:1',
      backend_used: 'melod:nano_included/auto',
      rounds_used: 1,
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
        compile_us: 120,
        entity_coverage_score: 0.91,
        unmapped_ratio: 0.04,
        class_uid_distribution: { '6002': 1, '6003': 1 },
        errors: [],
        warnings: [],
        counterexample_diff: '',
      },
      parser_vrl: draftedVrl,
      parser_yaml: `name: gcp_logging_ocsf\nparser_vrl: |\n  ${draftedVrl.replace(/\n/g, '\n  ')}\n`,
    });

    renderVrlTab();

    // 1. Fetch live events (1 matched + 1 fallback)
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe('2 events, 1 matched a rule'),
    );

    // 2. Click Fix with etch
    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));

    // Sends BOTH fallback and matched samples with log_source_id + promote: false
    await waitFor(() =>
      expect(mocks.forgeSynth).toHaveBeenCalledWith(
        {
          samples: [fallbackInput, matchedInput],
          source_hint: 'gcp_logging',
          log_source_id: 'lsrc_gcp_1',
          promote: false,
        },
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );

    // 3. Left pane enters Draft mode on Changes diff view showing added lines
    await waitFor(() =>
      expect(screen.getByTestId('vrl-editor-status').textContent).toBe('Draft, not live'),
    );
    const diffView = await screen.findByTestId('vrl-changes-diff-view');
    expect(diffView.textContent).toContain('.class_uid = 6002');
    expect(diffView.textContent).toContain('.app.name = "Auth service"');

    // 4. Right pane auto-recompares and shows improved match count + green diff
    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe(
        '2 of 2 match a rule, up from 1',
      ),
    );
    expect(within(screen.getByTestId('parser-event-row-0')).getByText('was Base Event')).toBeTruthy();

    // 5. CRITICAL: Must NEVER auto-save or auto-publish — operator controls stay in draft footer!
    expect(mocks.updateLogSource).not.toHaveBeenCalled();
    expect(mocks.publishLogSource).not.toHaveBeenCalled();
    expect(screen.getByTestId('vrl-discard-draft-btn')).toBeTruthy();
    expect(screen.getByTestId('vrl-save-draft-btn')).toBeTruthy();
    expect(screen.getByTestId('vrl-review-deploy-btn')).toBeTruthy();
  });

  it('ignores late Etch response when navigating to a different log source :id mid-synthesis (NAN-6204)', async () => {
    const fallbackInput = '2026/12/26 watchdog endpoint=Auth; success=true';
    mocks.testVrlLive.mockResolvedValueOnce([
      {
        input: fallbackInput,
        new_parse: {
          input: fallbackInput,
          success: true,
          output: { class_uid: 0, class_name: 'Base Event' },
        },
      },
    ]);

    let resolveLateSynth!: (v: unknown) => void;
    mocks.forgeSynth.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveLateSynth = resolve;
        }),
    );

    function NavButton() {
      const navigate = useNavigate();
      return (
        <button
          type="button"
          data-testid="nav-to-source-b-etch"
          onClick={() => navigate('/ingestion/log-sources/lsrc_other_2?tab=vrl')}
        >
          Go to B
        </button>
      );
    }

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/ingestion/log-sources/lsrc_gcp_1?tab=vrl']}>
          <NavButton />
          <Routes>
            <Route path="/ingestion/log-sources/:id" element={<LogSourceDetail />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() => expect(screen.getByTestId('parser-event-row-0')).toBeTruthy());

    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));
    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalledTimes(1));

    // Navigate away to Source B before Etch resolves
    fireEvent.click(screen.getByTestId('nav-to-source-b-etch'));
    await waitFor(() => expect(screen.queryByTestId('parser-etch-cancel-btn')).toBeNull());

    resolveLateSynth({
      promoted: false,
      parser_name: 'gcp_logging_ocsf',
      source_type: 'gcp_logging',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:1',
      backend_used: 'deterministic',
      rounds_used: 1,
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
        compile_us: 100,
        entity_coverage_score: 0.9,
        unmapped_ratio: 0.1,
        class_uid_distribution: { '6002': 1 },
        errors: [],
        warnings: [],
        counterexample_diff: '',
      },
      parser_vrl: '.class_uid = 9999 # stale from source A',
      parser_yaml: 'name: gcp_logging_ocsf\nparser_vrl: ".class_uid = 9999"\n',
    });
    await Promise.resolve();
    await Promise.resolve();

    // Source B must remain read-only and never receive Source A's Etch draft!
    expect(screen.getByTestId('vrl-editor-status').textContent).toBe('Live, read only');
    expect(screen.queryByTestId('vrl-changes-diff-view')).toBeNull();
  });

  it('preserves unsaved manual VRL edits behind a 1-click Restore banner when Etch drafts a replacement (P2-5)', async () => {
    const fallbackInput = '2026/12/26 watchdog endpoint=Auth; success=true';
    mocks.testVrlLive.mockResolvedValue([
      {
        input: fallbackInput,
        new_parse: {
          input: fallbackInput,
          success: true,
          output: { class_uid: 0, class_name: 'Base Event' },
        },
      },
    ]);
    mocks.forgeSynth.mockResolvedValueOnce({
      promoted: false,
      parser_name: 'gcp_logging_ocsf',
      source_type: 'gcp_logging',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:1',
      backend_used: 'melod:nano_included/auto',
      rounds_used: 1,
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
        compile_us: 100,
        entity_coverage_score: 0.9,
        unmapped_ratio: 0.1,
        class_uid_distribution: { '6002': 1 },
        errors: [],
        warnings: [],
        counterexample_diff: '',
      },
      parser_vrl: '.class_uid = 6002 # etch draft',
      parser_yaml: 'name: gcp_logging_ocsf\nparser_vrl: ".class_uid = 6002 # etch draft"\n',
    });

    renderVrlTab();

    // Enter Edit VRL and write unsaved manual edits
    fireEvent.click(screen.getByTestId('vrl-edit-btn'));
    const manualVrl = '.class_uid = 6003 # operator manual edits';
    fireEvent.change(screen.getByTestId('mock-vrl-editor'), { target: { value: manualVrl } });

    // Fetch an unmatched event and click Fix with etch
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() => expect(screen.getByTestId('parser-event-row-0')).toBeTruthy());
    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));

    // Etch draft applies AND non-destructive restore banner appears
    const notice = await screen.findByTestId('vrl-etch-previous-edits-notice');
    expect(notice.textContent).toContain('Etch replaced your unsaved');
    expect((screen.getByTestId('mock-vrl-editor') as HTMLTextAreaElement).value).toBe(
      '.class_uid = 6002 # etch draft',
    );

    // Clicking "Restore previous edits" brings back the exact manual VRL buffer in Whole file view!
    fireEvent.click(screen.getByTestId('vrl-etch-restore-previous-btn'));
    expect((screen.getByTestId('mock-vrl-editor') as HTMLTextAreaElement).value).toBe(manualVrl);
    expect(screen.queryByTestId('vrl-etch-previous-edits-notice')).toBeNull();
    expect(screen.queryByTestId('vrl-changes-diff-view')).toBeNull();
  });

  it('switches to Whole file view rather than an empty Changes view when Etch draft matches baselineVrl (P2-4)', async () => {
    const matchedInput = '{"protoPayload":{"methodName":"storage.buckets.update"}}';
    mocks.testVrlLive.mockResolvedValue([
      {
        input: matchedInput,
        new_parse: {
          input: matchedInput,
          success: true,
          output: { class_uid: 6003, class_name: 'API Activity' },
        },
      },
    ]);
    mocks.forgeSynth.mockResolvedValueOnce({
      promoted: false,
      parser_name: 'gcp_logging_ocsf',
      source_type: 'gcp_logging',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:1',
      backend_used: 'deterministic',
      rounds_used: 1,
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
        compile_us: 100,
        entity_coverage_score: 0.9,
        unmapped_ratio: 0.1,
        class_uid_distribution: { '6003': 1 },
        errors: [],
        warnings: [],
        counterexample_diff: '',
      },
      // Exact match to deployed baseline
      parser_vrl: mocks.activeParserVrl,
      parser_yaml: `name: gcp_logging_ocsf\nparser_vrl: |\n  ${mocks.activeParserVrl.replace(/\n/g, '\n  ')}\n`,
    });

    renderVrlTab();
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() => expect(screen.getByTestId('parser-event-row-0')).toBeTruthy());

    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));
    await waitFor(() =>
      expect(screen.getByTestId('vrl-editor-status').textContent).toBe('Draft, not live'),
    );
    // Must stay on Whole file (editor visible, no empty Changes diff screen)
    expect(screen.queryByTestId('vrl-changes-diff-view')).toBeNull();
    expect(screen.getByTestId('mock-vrl-editor').className).not.toContain('hidden');
  });

  it('unions stratified multi-shape catalog samples with 10 loaded Test Lab rows and passes log_source_id on Fix with etch (NAN-6237)', async () => {
    const failingRow = '2026/12/26 watchdog endpoint=Checkout; success=false';
    const loadedRows = [
      {
        input: failingRow,
        new_parse: {
          input: failingRow,
          success: true,
          output: { class_uid: 0, class_name: 'Base Event' },
        },
      },
      ...Array.from({ length: 9 }, (_, i) => {
        const raw = `{"protoPayload":{"methodName":"storage.buckets.op_${i}"}}`;
        return {
          input: raw,
          new_parse: {
            input: raw,
            success: true,
            output: { class_uid: 6003, class_name: 'API Activity' },
          },
        };
      }),
    ];
    const natFlow = '{"logName":"projects/p/logs/nat_flows","jsonPayload":{"src_ip":"10.0.0.9"}}';
    const vpcFlow = '{"logName":"projects/p/logs/vpc_flows","jsonPayload":{"bytes_sent":"128"}}';

    mocks.testVrlLive.mockResolvedValue(loadedRows);
    mocks.forgeSamples.mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 4,
      unmatched_shapes_seen: 1,
      samples: [failingRow, natFlow, vpcFlow],
      shapes: [],
    });
    mocks.forgeSynth.mockResolvedValueOnce({
      promoted: false,
      parser_name: 'gcp_logging_ocsf',
      source_type: 'gcp_logging',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:gcp:union',
      backend_used: 'melod:nano_included/auto',
      rounds_used: 1,
      hotswap_us: 0,
      diagnostics: [],
      verification: {
        passed: true,
        gate1_compile_ok: true,
        gate2_runtime_ok: true,
        gate3_contract_ok: true,
        gate4_linter_ok: true,
        gate5_coverage_ok: true,
        samples_tested: 12,
        samples_parsed_ok: 12,
        garbage_routed_to_base: true,
        compile_us: 110,
        entity_coverage_score: 0.94,
        unmapped_ratio: 0.03,
        class_uid_distribution: { '4001': 2, '6002': 1, '6003': 9 },
        errors: [],
        warnings: [],
        counterexample_diff: '',
      },
      parser_vrl: '.class_uid = 6002 # additive union update',
      parser_yaml: 'name: gcp_logging_ocsf\nparser_vrl: ".class_uid = 6002 # additive union update"\n',
    });

    renderVrlTab();
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe('10 events, 9 matched a rule'),
    );

    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));

    await waitFor(() =>
      expect(mocks.forgeSamples).toHaveBeenCalledWith(
        {
          source_type: 'gcp_logging',
          log_source_id: 'lsrc_gcp_1',
          mode: 'all',
          limit: 256,
        },
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );
    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalledTimes(1));
    const [req] = mocks.forgeSynth.mock.calls[0];
    expect(req.log_source_id).toBe('lsrc_gcp_1');
    expect(req.samples[0]).toBe(failingRow);
    expect(req.samples).toHaveLength(12);
    expect(req.samples).toContain(natFlow);
    expect(req.samples).toContain(vpcFlow);
  });

  it('NAN-6240: routed source without match_values resolves canonical name slug across VRL Editor, Latest events, and Fix with Etch', async () => {
    mocks.sourceOverrides = {
      id: 'lsrc_mssp_1',
      name: 'ops_nano_mssp_cp',
      source_type: 'routed',
      match_values: null,
      deployed: false,
      deployed_at: undefined,
      first_deployed_at: null,
      enabled: false,
      lifecycle_status: 'active',
    };
    const rawLine = '{"timestamp":"2026-12-27T18:00:00Z","service":"mssp-cp","event":"tenant.heartbeat"}';
    mocks.testVrlLive.mockResolvedValue([
      {
        input: rawLine,
        new_parse: {
          input: rawLine,
          success: true,
          output: { class_uid: 0, class_name: 'Base Event', message: rawLine },
        },
      },
    ]);
    mocks.forgeSamples.mockResolvedValueOnce({
      source_type: 'ops_nano_mssp_cp',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 1,
      unmatched_shapes_seen: 1,
      samples: [rawLine],
      shapes: [],
    });
    mocks.forgeSynth.mockResolvedValueOnce({
      promoted: false,
      parser_name: 'ops_nano_mssp_cp_ocsf',
      source_type: 'ops_nano_mssp_cp',
      ocsf_version: '1.10.0',
      tenant_id: 'default',
      fingerprint: 'fp:mssp',
      backend_used: 'deterministic-offline',
      rounds_used: 1,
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
        compile_us: 50,
        entity_coverage_score: 0.9,
        unmapped_ratio: 0.05,
        class_uid_distribution: { '6003': 1 },
        errors: [],
        warnings: [],
        counterexample_diff: '',
      },
      parser_vrl: '.class_uid = 6003',
      parser_yaml: 'name: ops_nano_mssp_cp_ocsf\nparser_vrl: ".class_uid = 6003"\n',
    });

    renderVrlTab();

    // Editor header must show canonical name slug, never literal "routed.vrl".
    expect(screen.getByText('ops_nano_mssp_cp.vrl')).toBeTruthy();

    // Latest events live test must scope on `ops_nano_mssp_cp`, NOT `routed`.
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() => expect(mocks.testVrlLive).toHaveBeenCalledTimes(1));
    expect(mocks.testVrlLive).toHaveBeenCalledWith(
      expect.objectContaining({
        sourceType: 'ops_nano_mssp_cp',
      }),
    );
    await waitFor(() => expect(screen.getByTestId('parser-event-row-0')).toBeTruthy());

    // Fix with Etch must query samples and synthesize with `ops_nano_mssp_cp`, NOT `routed`.
    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));
    await waitFor(() =>
      expect(mocks.forgeSamples).toHaveBeenCalledWith(
        expect.objectContaining({
          source_type: 'ops_nano_mssp_cp',
          log_source_id: 'lsrc_mssp_1',
        }),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );
    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalledTimes(1));
    const [synthReq] = mocks.forgeSynth.mock.calls[0];
    expect(synthReq.source_hint).toBe('ops_nano_mssp_cp');
    expect(synthReq.log_source_id).toBe('lsrc_mssp_1');
  });
});
