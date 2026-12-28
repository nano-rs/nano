// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6202: Redesigned ParserTestLab tests:
 * - Honest rule-match classification (`10 events, 2 matched a rule`, `Base Event, no rule`)
 * - `Latest that matched no rule` sending `unmatchedOnly: true` + 10/25/50 limit selector
 * - `Paste raw logs` mode with Auto OCSF normalize and honest classification
 * - Draft compare mode (`10 of 10 match a rule, up from 2`, `Show only changes`)
 * - Diagnostics tab (`Show line N` and `Show the event` jump callbacks)
 * - Global `Ask pivt` button calling `openPivtPanel` (no embedded pivt window), gated on enterprise + melod
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { CapabilitiesContext, type CapabilitiesContextValue } from '@/hooks/use-capabilities';
import type { LiveTestResult, LogSourceTestResult } from '@/lib/api/types';

const mocks = vi.hoisted(() => ({
  testVrl: vi.fn(),
  testVrlLive: vi.fn(),
  forgeSynth: vi.fn(),
  forgeSamples: vi.fn(),
  search: vi.fn(),
  toast: vi.fn(),
  openPivtPanel: vi.fn(),
  permissions: new Set<string>(['search:execute', 'melod:parser']),
  isOcsf: true,
}));

vi.mock('@/lib/api', () => ({
  api: {
    search: mocks.search,
    parsersForge: {
      synth: mocks.forgeSynth,
      samples: mocks.forgeSamples,
    },
  },
}));

vi.mock('@/hooks/useSchemaFieldMap', () => ({
  useIsOcsfOptional: () => mocks.isOcsf,
}));

vi.mock('@/hooks/use-api', () => ({
  useTestLogSourceVrl: () => ({ mutate: mocks.testVrl, loading: false }),
  useTestLogSourceVrlLive: () => ({ mutate: mocks.testVrlLive, loading: false }),
}));

vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: mocks.toast }),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (perm: string) => mocks.permissions.has(perm),
  }),
}));

vi.mock('@/enterprise/components/pivt/commands/router', () => ({
  openPivtPanel: mocks.openPivtPanel,
}));

import { ParserTestLab, type ParserTestLabProps } from './ParserTestLab';

const ENTERPRISE_CAPS: CapabilitiesContextValue = {
  edition: 'enterprise',
  version: '2.7.4',
  capabilities: {
    cases: true,
    notebooks: true,
    risk: true,
    melod: true,
    customEnrichment: true,
    agentEnrichment: true,
    aiTuning: true,
    playbooks: true,
    incidents: true,
    siemHealth: true,
    sso: true,
    observabilityConvergence: true,
    iocLists: true,
    soar: true,
    threatIntel: true,
  },
};

const OPEN_CAPS: CapabilitiesContextValue = {
  ...ENTERPRISE_CAPS,
  edition: 'open',
  capabilities: { ...ENTERPRISE_CAPS.capabilities, melod: false },
};

function makeMatchedParse(operation = 'storage.buckets.update'): LogSourceTestResult {
  return {
    input: `{"protoPayload":{"methodName":"${operation}"}}`,
    success: true,
    output: {
      class_uid: 6003,
      class_name: 'API Activity',
      category_uid: 6,
      category_name: 'Application Activity',
      activity_id: 3,
      activity_name: 'Update',
      api: { operation },
      src_endpoint: { ip: '203.0.113.42' },
    },
    schema_validation: { valid: true, schema_version: '1.9.0', errors: [], warnings: [] },
  };
}

function makeFallbackParse(endpoint = 'Auth service'): LogSourceTestResult {
  return {
    input: `2026/12/26 14:31:21 [watchdog.executeEndpoint] endpoint=${endpoint}; success=true`,
    success: true,
    output: {
      class_uid: 0,
      class_name: 'Base Event',
      category_uid: 0,
      category_name: 'Uncategorized',
      activity_id: 99,
      activity_name: 'Other',
      metadata: { log_level: 'error' },
      cloud: { provider: 'GCP' },
    },
    schema_validation: { valid: true, schema_version: '1.9.0', errors: [], warnings: [] },
  };
}

function makeDraftMatchedParse(appName = 'Auth service'): LogSourceTestResult {
  return {
    input: `2026/12/26 14:31:21 [watchdog.executeEndpoint] endpoint=${appName}; success=true`,
    success: true,
    output: {
      class_uid: 6002,
      class_name: 'Application Lifecycle',
      category_uid: 6,
      category_name: 'Application Activity',
      activity_id: 99,
      activity_name: 'Health check',
      app: { name: appName },
      metadata: { log_level: 'error' },
      cloud: { provider: 'GCP' },
    },
    schema_validation: { valid: true, schema_version: '1.9.0', errors: [], warnings: [] },
  };
}

function renderLab(
  props: Partial<ParserTestLabProps> = {},
  caps: CapabilitiesContextValue | null = ENTERPRISE_CAPS,
) {
  const ui = (
    <ParserTestLab
      vrlCode={[
        'src = { "ip": "0.0.0.0" }',
        'ocsf = {',
        '  "class_uid": 6003,',
        '  "class_name": "API Activity",',
        '  "src_endpoint": src',
        '}',
      ].join('\n')}
      sourceType="gcp_logging"
      sourceName="GCP Logging"
      {...props}
    />
  );
  if (!caps) return render(ui);
  return render(
    <CapabilitiesContext.Provider value={caps}>{ui}</CapabilitiesContext.Provider>,
  );
}

beforeEach(() => {
  Element.prototype.hasPointerCapture ??= () => false;
  Element.prototype.setPointerCapture ??= () => {};
  Element.prototype.releasePointerCapture ??= () => {};
  Element.prototype.scrollIntoView ??= () => {};
  vi.clearAllMocks();
  mocks.permissions = new Set(['search:execute', 'melod:parser']);
  mocks.isOcsf = true;
});

afterEach(cleanup);

describe('ParserTestLab redesign (NAN-6202)', () => {
  it('classifies live results honestly as 10 events, 2 matched a rule and never toasts All tests passed on Base Event fallbacks', async () => {
    const livePayload: LiveTestResult[] = [
      { input: makeFallbackParse('Auth service').input, new_parse: makeFallbackParse('Auth service') },
      { input: makeMatchedParse('storage.buckets.update').input, new_parse: makeMatchedParse('storage.buckets.update') },
      ...Array.from({ length: 7 }, (_, i) => {
        const p = makeFallbackParse(`Worker ${i + 1}`);
        return { input: p.input, new_parse: p };
      }),
      { input: makeMatchedParse('CreateServiceAccount').input, new_parse: makeMatchedParse('CreateServiceAccount') },
    ];
    mocks.testVrlLive.mockResolvedValueOnce(livePayload);

    const onHighlightLine = vi.fn();
    renderLab({ onHighlightLine });

    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));

    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe('10 events, 2 matched a rule'),
    );

    expect(screen.getByTestId('parser-event-status-0').textContent).toBe('Base Event, no rule');
    expect(screen.getByTestId('parser-event-status-1').textContent).toBe('API Activity');

    // Never report "All tests passed" when 8 of 10 events fell back to Base Event!
    expect(mocks.toast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: '10 events, 2 matched a rule',
      }),
    );

    // Clickable `line N` pill on the matched event highlights the VRL line.
    const matchedRow = screen.getByTestId('parser-event-row-1');
    const lineBtn = within(matchedRow).getByRole('button', {
      name: /Show line 3, which sets class_uid/i,
    });
    fireEvent.click(lineBtn);
    expect(onHighlightLine).toHaveBeenCalledWith(3);
  });

  it('sends unmatchedOnly: true and chosen limit when Latest that matched no rule is selected', async () => {
    const unmatchedPayload: LiveTestResult[] = Array.from({ length: 8 }, (_, i) => {
      const p = makeFallbackParse(`Service ${i + 1}`);
      return { input: p.input, new_parse: p };
    });
    mocks.testVrlLive.mockResolvedValueOnce(unmatchedPayload);

    renderLab();

    // Open source selector and pick "Latest that matched no rule"
    fireEvent.click(screen.getByTestId('parser-source-select'));
    fireEvent.click(await screen.findByRole('option', { name: 'Latest that matched no rule' }));

    // Open count selector and pick 25
    fireEvent.click(screen.getByTestId('parser-limit-select'));
    fireEvent.click(await screen.findByRole('option', { name: '25' }));

    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));

    await waitFor(() =>
      expect(mocks.testVrlLive).toHaveBeenCalledWith({
        vrlCode: expect.any(String),
        sourceType: 'gcp_logging',
        currentVrl: undefined,
        limit: 25,
        unmatchedOnly: true,
      }),
    );

    expect(screen.getByTestId('parser-test-summary').textContent).toBe(
      '8 events, none matched a rule',
    );
  });

  it('supports Paste raw logs mode with Auto OCSF normalize and honest per-event classification', async () => {
    mocks.testVrl
      .mockResolvedValueOnce(makeMatchedParse('storage.buckets.update'))
      .mockResolvedValueOnce({
        input: 'bad',
        success: false,
        error: 'OCSF validation failed: time: required',
        output: { class_uid: 6003, class_name: 'API Activity' },
        schema_validation: {
          valid: false,
          schema_version: '1.9.0',
          errors: [{ code: 'MISSING_REQUIRED', attribute_path: 'time', message: 'required' }],
          warnings: [],
        },
      });

    renderLab({ logSourceId: 'lsrc_gcp_1' });

    fireEvent.click(screen.getByTestId('parser-source-select'));
    fireEvent.click(await screen.findByRole('option', { name: 'Paste raw logs' }));

    fireEvent.change(screen.getByTestId('parser-paste-textarea'), {
      target: { value: '{"good":1}\n{"bad":2}' },
    });
    fireEvent.click(screen.getByTestId('parser-test-auto-normalize'));
    fireEvent.click(screen.getByTestId('parser-paste-test-btn'));

    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe(
        '2 events, 1 matched a rule',
      ),
    );
    expect(screen.getByTestId('parser-event-status-0').textContent).toBe('API Activity');
    expect(screen.getByTestId('parser-event-status-1').textContent).toBe('OCSF error');
    expect(mocks.testVrl).toHaveBeenCalledWith(
      expect.objectContaining({
        logSourceId: 'lsrc_gcp_1',
        ocsfAutoNormalize: true,
      }),
    );
  });

  it('shows draft before/after comparison summary and Show only changes toggle', async () => {
    const comparePayload: LiveTestResult[] = [
      {
        input: makeDraftMatchedParse('Auth service').input,
        new_parse: makeDraftMatchedParse('Auth service'),
        current_parse: makeFallbackParse('Auth service'),
      },
      {
        input: makeMatchedParse('storage.buckets.update').input,
        new_parse: makeMatchedParse('storage.buckets.update'),
        current_parse: makeMatchedParse('storage.buckets.update'),
      },
    ];
    mocks.testVrlLive.mockResolvedValueOnce(comparePayload);

    renderLab({ currentDeployedVrl: '. = .', isDraftMode: true });

    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));

    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe(
        '2 of 2 match a rule, up from 1',
      ),
    );

    const firstRow = screen.getByTestId('parser-event-row-0');
    expect(within(firstRow).getByText('was Base Event')).toBeTruthy();
    expect(within(firstRow).getByText('new')).toBeTruthy();
    expect(within(firstRow).getByText('cloud.provider')).toBeTruthy();

    // Toggle "Show only changes" -> unchanged `cloud.provider` disappears!
    fireEvent.click(screen.getByTestId('parser-toggle-only-changes'));
    expect(screen.getByTestId('parser-toggle-only-changes').textContent).toBe('Show all fields');
    expect(within(firstRow).queryByText('cloud.provider')).toBeNull();
    expect(within(firstRow).getByText('app.name')).toBeTruthy();
  });

  it('jumps to VRL line and parsed event from Diagnostics tab', async () => {
    const fallback = makeFallbackParse('Auth service');
    mocks.testVrlLive.mockResolvedValueOnce([{ input: fallback.input, new_parse: fallback }]);

    const onHighlightLine = vi.fn();
    renderLab({ onHighlightLine });

    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() => expect(screen.getByTestId('parser-event-row-0')).toBeTruthy());

    // Collapse all events first so we can verify "Show the event" re-expands it.
    fireEvent.click(screen.getByTestId('parser-toggle-expand-all'));

    // Switch to Diagnostics tab
    fireEvent.click(screen.getByTestId('parser-panel-tab-diag'));

    // Static VRL smell `0.0.0.0` on line 1
    const showLineBtn = await screen.findByTestId('diag-show-line-1');
    fireEvent.click(showLineBtn);
    expect(onHighlightLine).toHaveBeenCalledWith(1);

    // Event-linked diagnostic -> switches back to Parsed events and expands event 0
    const showEventBtns = screen.getAllByTestId('diag-show-event-0');
    fireEvent.click(showEventBtns[0]);

    const rowBtn = within(screen.getByTestId('parser-event-row-0')).getByRole('button', {
      expanded: true,
    });
    expect(rowBtn).toBeTruthy();
  });

  it('opens global pivt chat via openPivtPanel with no embedded pivt window and hides Ask pivt on open edition', async () => {
    const fallback = makeFallbackParse('Auth service');
    mocks.testVrlLive.mockResolvedValueOnce([{ input: fallback.input, new_parse: fallback }]);

    const { unmount } = renderLab({}, ENTERPRISE_CAPS);

    // Only two right-pane tabs: Parsed events + Diagnostics (NO embedded pivt tab!)
    const tabs = screen.getAllByRole('tab');
    expect(tabs.map((t) => t.textContent?.replace(/\d+$/, '').trim())).toEqual([
      'Parsed events',
      'Diagnostics',
    ]);

    // Clicking Ask pivt opens global pivt drawer
    fireEvent.click(screen.getByTestId('parser-ask-pivt-btn'));
    expect(mocks.openPivtPanel).toHaveBeenCalledWith();

    // Fetch an unmatched event -> contextual "Ask pivt to draft a rule" opens global pivt with prefill
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    const draftRuleBtn = await screen.findByTestId('parser-ask-pivt-draft-rule-btn');
    fireEvent.click(draftRuleBtn);
    expect(mocks.openPivtPanel).toHaveBeenCalledWith(
      'Draft a VRL rule for the 1 unmatched event in GCP Logging',
    );

    unmount();

    // Open edition fails closed: no Ask pivt button rendered
    renderLab({}, OPEN_CAPS);
    expect(screen.queryByTestId('parser-ask-pivt-btn')).toBeNull();
  });

  it('drops stale in-flight live responses and clears results when switching log sources', async () => {
    let resolveFirst!: (val: LiveTestResult[]) => void;
    mocks.testVrlLive.mockImplementationOnce(
      () =>
        new Promise<LiveTestResult[]>((resolve) => {
          resolveFirst = resolve;
        }),
    );

    const { rerender } = renderLab({ logSourceId: 'lsrc_a', sourceType: 'gcp_logging' });
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));

    // Switch to another source before the first request resolves
    rerender(
      <CapabilitiesContext.Provider value={ENTERPRISE_CAPS}>
        <ParserTestLab
          vrlCode=". = ."
          logSourceId="lsrc_b"
          sourceType="okta_system_log"
          sourceName="Okta"
        />
      </CapabilitiesContext.Provider>,
    );

    const staleParse = makeMatchedParse('stale.op');
    resolveFirst([{ input: staleParse.input, new_parse: staleParse }]);
    await Promise.resolve();
    await Promise.resolve();

    expect(screen.queryByTestId('parser-test-summary')).toBeNull();
  });

  it('adapts cleanly to UDM deployments (hides unmatched filter & Auto OCSF normalize, classifies UDM events as matched)', async () => {
    mocks.isOcsf = false;
    mocks.testVrlLive.mockResolvedValueOnce([
      {
        input: '{"user":"alice","event":"USER_LOGIN"}',
        new_parse: {
          input: '{"user":"alice","event":"USER_LOGIN"}',
          success: true,
          output: { event_type: 'USER_LOGIN', principal: { user: 'alice' } },
        },
      },
    ]);

    renderLab();

    // Open source select: "Latest that matched no rule" must NOT be shown in UDM mode.
    fireEvent.click(screen.getByTestId('parser-source-select'));
    expect(screen.queryByRole('option', { name: 'Latest that matched no rule' })).toBeNull();
    fireEvent.click(screen.getByRole('option', { name: 'Latest events' }));

    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe('1 event, matched a rule'),
    );
    expect(screen.getByTestId('parser-event-status-0').textContent).toBe('USER_LOGIN');

    // Switch to Paste raw logs: Auto OCSF normalize checkbox must NOT be shown.
    fireEvent.click(screen.getByTestId('parser-source-select'));
    fireEvent.click(await screen.findByRole('option', { name: 'Paste raw logs' }));
    expect(screen.queryByTestId('parser-test-auto-normalize')).toBeNull();
  });

  it('indexes extensionVrl lines and diagnostics when extensionVrl is provided (P1-4)', async () => {
    mocks.testVrl.mockResolvedValueOnce(makeMatchedParse('storage.buckets.update'));
    const onHighlightLine = vi.fn();

    renderLab({
      vrlCode: '. = .',
      extensionVrl: '# extension overlay\n.src_endpoint.ip = "203.0.113.42"\n.api.operation = "storage.buckets.update"',
      onHighlightLine,
    });

    // Extension mode defaults straight to Paste raw logs
    fireEvent.change(screen.getByTestId('parser-paste-textarea'), {
      target: { value: '{"op":"update"}' },
    });
    fireEvent.click(screen.getByTestId('parser-paste-test-btn'));
    await waitFor(() => expect(screen.getByTestId('parser-event-row-0')).toBeTruthy());

    // Clicking line pill jumps to line 2 in extensionVrl (NOT base vrlCode!)
    const row = screen.getByTestId('parser-event-row-0');
    fireEvent.click(within(row).getByRole('button', { name: /Show line 2, which sets src_endpoint\.ip/i }));
    expect(onHighlightLine).toHaveBeenCalledWith(2);

    // Diagnostics tab must NOT flag base `. = .` raw pass-through smell in Extension mode.
    fireEvent.click(screen.getByTestId('parser-panel-tab-diag'));
    expect(screen.getByTestId('parser-diagnostics-clean')).toBeTruthy();
  });

  it('shows informative non-destructive toast when unmatched_only returns 200 [] (P2-1)', async () => {
    mocks.testVrlLive.mockResolvedValueOnce([]);
    renderLab();

    fireEvent.click(screen.getByTestId('parser-source-select'));
    fireEvent.click(await screen.findByRole('option', { name: 'Latest that matched no rule' }));
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));

    await waitFor(() =>
      expect(screen.getByText('No unmatched events were returned.')).toBeTruthy(),
    );
    expect(mocks.toast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: 'No unmatched events found',
      }),
    );
    expect(mocks.toast.mock.calls[0][0].variant).not.toBe('destructive');
  });

  it('clears cached draft comparison results when resultsRevision increments or draft mode ends (P2-2) and isolates expandedRows per mode (P2-6)', async () => {
    const comparePayload: LiveTestResult[] = [
      {
        input: makeDraftMatchedParse('Auth service').input,
        new_parse: makeDraftMatchedParse('Auth service'),
        current_parse: makeFallbackParse('Auth service'),
      },
    ];
    mocks.testVrlLive.mockResolvedValueOnce(comparePayload);

    const { rerender } = renderLab({
      currentDeployedVrl: '. = .',
      isDraftMode: true,
      resultsRevision: 0,
    });

    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe(
        '1 of 1 matches a rule, up from 0',
      ),
    );

    // Leaving draft mode / bumping resultsRevision clears stale draft comparisons!
    rerender(
      <CapabilitiesContext.Provider value={ENTERPRISE_CAPS}>
        <ParserTestLab
          vrlCode=". = ."
          sourceType="gcp_logging"
          sourceName="GCP Logging"
          isDraftMode={false}
          resultsRevision={1}
        />
      </CapabilitiesContext.Provider>,
    );
    expect(screen.queryByTestId('parser-test-summary')).toBeNull();

    // P2-6: aria-expanded reflects anyExpanded accurately
    mocks.testVrlLive.mockResolvedValueOnce([
      { input: makeMatchedParse('op1').input, new_parse: makeMatchedParse('op1') },
      { input: makeMatchedParse('op2').input, new_parse: makeMatchedParse('op2') },
      { input: makeMatchedParse('op3').input, new_parse: makeMatchedParse('op3') },
    ]);
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    const toggleBtn = await screen.findByTestId('parser-toggle-expand-all');
    // First 2 of 3 are expanded initially -> button says "Collapse all" and aria-expanded="true"
    expect(toggleBtn.textContent).toBe('Collapse all');
    expect(toggleBtn.getAttribute('aria-expanded')).toBe('true');
    fireEvent.click(toggleBtn);
    expect(toggleBtn.textContent).toBe('Expand all');
    expect(toggleBtn.getAttribute('aria-expanded')).toBe('false');
  });
});

describe('ParserTestLab in-editor Draft/Fix with etch (NAN-6204)', () => {
  const synthSuccessResp = {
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
      compile_us: 150,
      entity_coverage_score: 0.92,
      unmapped_ratio: 0.05,
      class_uid_distribution: { '6002': 1, '6003': 1 },
      errors: [],
      warnings: [],
      counterexample_diff: '',
    },
    parser_vrl: '.class_uid = 6002\n.app.name = "Auth service"',
    parser_yaml: 'name: gcp_logging_ocsf\nparser_vrl: |\n  .class_uid = 6002\n',
  };

  it('gates Draft/Fix with etch strictly on OCSF + parsers:create + log_sources:edit + non-extension', () => {
    const onApplyEtchDraft = vi.fn();
    mocks.permissions = new Set(['search:execute', 'parsers:create', 'log_sources:edit']);
    mocks.isOcsf = true;

    const { unmount } = renderLab({ onApplyEtchDraft });
    expect(screen.getByTestId('parser-draft-etch-btn').textContent).toContain('Draft with etch');
    unmount();

    // Hidden on UDM deployments
    mocks.isOcsf = false;
    const udm = renderLab({ onApplyEtchDraft });
    expect(screen.queryByTestId('parser-draft-etch-btn')).toBeNull();
    udm.unmount();

    // Hidden when missing parsers:create
    mocks.isOcsf = true;
    mocks.permissions = new Set(['search:execute', 'log_sources:edit']);
    const noCreate = renderLab({ onApplyEtchDraft });
    expect(screen.queryByTestId('parser-draft-etch-btn')).toBeNull();
    noCreate.unmount();

    // Hidden when missing log_sources:edit
    mocks.permissions = new Set(['search:execute', 'parsers:create']);
    const noEdit = renderLab({ onApplyEtchDraft });
    expect(screen.queryByTestId('parser-draft-etch-btn')).toBeNull();
    noEdit.unmount();

    // Hidden on ExtensionTab (extensionVrl !== undefined)
    mocks.permissions = new Set(['search:execute', 'parsers:create', 'log_sources:edit']);
    const ext = renderLab({ onApplyEtchDraft, extensionVrl: '.ext = 1' });
    expect(screen.queryByTestId('parser-draft-etch-btn')).toBeNull();
    ext.unmount();
  });

  it('sends BOTH unmatched and matched raw samples with promote:false, calls onApplyEtchDraft, and auto-recompares', async () => {
    mocks.permissions = new Set(['search:execute', 'melod:parser', 'parsers:create', 'log_sources:edit']);
    const matched = makeMatchedParse('storage.buckets.update');
    const fallback = makeFallbackParse('Auth service');
    const draftFixed = makeDraftMatchedParse('Auth service');

    mocks.testVrlLive
      .mockResolvedValueOnce([
        { input: fallback.input, new_parse: fallback },
        { input: matched.input, new_parse: matched },
      ])
      .mockResolvedValueOnce([
        { input: draftFixed.input, new_parse: draftFixed, current_parse: fallback },
        { input: matched.input, new_parse: matched, current_parse: matched },
      ]);
    mocks.forgeSynth.mockResolvedValueOnce(synthSuccessResp);

    const onApplyEtchDraft = vi.fn();
    renderLab({
      deployedBaselineVrl: '.class_uid = 6003',
      onApplyEtchDraft,
    });

    // Initially shows "Draft with etch"
    expect(screen.getByTestId('parser-draft-etch-btn').textContent).toContain('Draft with etch');

    // Fetch live events -> 1 matched + 1 fallback -> switches to "Fix with etch" + banner button
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe('2 events, 1 matched a rule'),
    );
    expect(screen.getByTestId('parser-draft-etch-btn').textContent).toContain('Fix with etch');
    const bannerBtn = screen.getByTestId('parser-fix-with-etch-banner-btn');
    expect(bannerBtn.textContent).toBe('Fix with etch');

    // Click Fix with etch
    fireEvent.click(bannerBtn);

    await waitFor(() =>
      expect(mocks.forgeSynth).toHaveBeenCalledWith(
        {
          samples: [fallback.input, matched.input],
          source_hint: 'gcp_logging',
          promote: false,
        },
        expect.objectContaining({
          signal: expect.any(AbortSignal),
          onProgress: expect.any(Function),
        }),
      ),
    );

    await waitFor(() =>
      expect(onApplyEtchDraft).toHaveBeenCalledWith(
        synthSuccessResp.parser_vrl,
        expect.objectContaining({
          samplesUsed: 2,
          provider: 'melod:nano_included/auto',
          parserName: 'gcp_logging_ocsf',
        }),
      ),
    );

    // Automatically re-runs live comparison against deployed baseline!
    await waitFor(() =>
      expect(mocks.testVrlLive).toHaveBeenNthCalledWith(2, {
        vrlCode: synthSuccessResp.parser_vrl,
        sourceType: 'gcp_logging',
        currentVrl: '.class_uid = 6003',
        limit: 10,
        unmatchedOnly: false,
      }),
    );
    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe(
        '2 of 2 match a rule, up from 1',
      ),
    );
  });

  it('prefers stratified live shapes via /api/parsers/forge/samples when Draft with etch runs with no loaded events, and falls back to search when empty (NAN-6207)', async () => {
    mocks.permissions = new Set(['search:execute', 'parsers:view', 'parsers:create', 'log_sources:edit']);
    mocks.forgeSamples.mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 3,
      unmatched_shapes_seen: 1,
      samples: [
        '{"logName":"projects/p1/logs/nat_flows","jsonPayload":{"src":"10.0.0.1"}}',
        '{"logName":"projects/p1/logs/stdout","textPayload":"watchdog ok"}',
      ],
      shapes: [],
    });
    mocks.forgeSynth.mockResolvedValueOnce(synthSuccessResp);
    mocks.testVrlLive.mockResolvedValueOnce([]);

    const onApplyEtchDraft = vi.fn();
    const { unmount } = renderLab({ onApplyEtchDraft, logSourceId: 'lsrc_gcp_99' });

    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));

    await waitFor(() =>
      expect(mocks.forgeSamples).toHaveBeenCalledWith(
        {
          source_type: 'gcp_logging',
          log_source_id: 'lsrc_gcp_99',
          mode: 'all',
          limit: 256,
        },
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );
    await waitFor(() =>
      expect(mocks.forgeSynth).toHaveBeenCalledWith(
        expect.objectContaining({
          samples: [
            '{"logName":"projects/p1/logs/nat_flows","jsonPayload":{"src":"10.0.0.1"}}',
            '{"logName":"projects/p1/logs/stdout","textPayload":"watchdog ok"}',
          ],
          log_source_id: 'lsrc_gcp_99',
          promote: false,
        }),
        expect.anything(),
      ),
    );
    expect(mocks.search).not.toHaveBeenCalled();
    expect(onApplyEtchDraft).toHaveBeenCalledTimes(1);
    unmount();
  });

  it('auto-fetches live raw samples when no events are loaded yet, and warns cleanly without search:execute', async () => {
    mocks.permissions = new Set(['search:execute', 'parsers:view', 'parsers:create', 'log_sources:edit']);
    mocks.forgeSamples.mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'all',
      source: 'empty',
      total_shapes_seen: 0,
      unmatched_shapes_seen: 0,
      samples: [],
      shapes: [],
    });
    mocks.search.mockResolvedValueOnce({
      results: [{ raw_data: 'watchdog endpoint=Auth; success=true' }],
      total_count: 1,
      execution_time_ms: 4,
      fields: [],
    });
    mocks.forgeSynth.mockResolvedValueOnce(synthSuccessResp);
    mocks.testVrlLive.mockResolvedValueOnce([]);

    const onApplyEtchDraft = vi.fn();
    const { unmount } = renderLab({ onApplyEtchDraft });

    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));

    await waitFor(() =>
      expect(mocks.search).toHaveBeenCalledWith(
        expect.objectContaining({
          query: expect.stringContaining('| fields raw_data, message'),
        }),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );
    await waitFor(() =>
      expect(mocks.forgeSynth).toHaveBeenCalledWith(
        expect.objectContaining({
          samples: ['watchdog endpoint=Auth; success=true'],
          promote: false,
        }),
        expect.anything(),
      ),
    );
    expect(onApplyEtchDraft).toHaveBeenCalledTimes(1);
    unmount();

    // Without search:execute and with no live shapes or pasted samples -> helpful non-destructive toast, no synth call
    vi.clearAllMocks();
    mocks.permissions = new Set(['parsers:view', 'parsers:create', 'log_sources:edit']);
    mocks.forgeSamples.mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'all',
      source: 'empty',
      total_shapes_seen: 0,
      unmatched_shapes_seen: 0,
      samples: [],
      shapes: [],
    });
    renderLab({ onApplyEtchDraft });
    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));
    await waitFor(() =>
      expect(mocks.toast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Sample logs needed' }),
      ),
    );
    expect(mocks.toast.mock.calls[0][0].variant).not.toBe('destructive');
    expect(mocks.forgeSynth).not.toHaveBeenCalled();
  });

  it('ignores stale Etch responses when switching sources, cancelling, or unmounting mid-flight', async () => {
    mocks.permissions = new Set(['search:execute', 'parsers:create', 'log_sources:edit']);
    const fallback = makeFallbackParse('Auth service');
    mocks.testVrlLive.mockResolvedValueOnce([{ input: fallback.input, new_parse: fallback }]);

    let resolveSynth!: (val: typeof synthSuccessResp) => void;
    let capturedSignal: AbortSignal | undefined;
    mocks.forgeSynth.mockImplementationOnce(
      (_req: unknown, opts?: { signal?: AbortSignal }) => {
        capturedSignal = opts?.signal;
        return new Promise((resolve) => {
          resolveSynth = resolve;
        });
      },
    );

    const onApplyEtchDraft = vi.fn();
    const { rerender, unmount } = renderLab({
      logSourceId: 'lsrc_a',
      sourceType: 'gcp_logging',
      onApplyEtchDraft,
    });

    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() => expect(screen.getByTestId('parser-event-row-0')).toBeTruthy());

    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));
    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalledTimes(1));
    expect(screen.getByTestId('parser-etch-cancel-btn')).toBeTruthy();

    // Switch to another source before synth resolves -> aborts signal & drops late response
    rerender(
      <CapabilitiesContext.Provider value={ENTERPRISE_CAPS}>
        <ParserTestLab
          vrlCode=". = ."
          logSourceId="lsrc_b"
          sourceType="okta_system_log"
          sourceName="Okta"
          onApplyEtchDraft={onApplyEtchDraft}
        />
      </CapabilitiesContext.Provider>,
    );
    expect(capturedSignal?.aborted).toBe(true);

    resolveSynth(synthSuccessResp);
    await Promise.resolve();
    await Promise.resolve();
    expect(onApplyEtchDraft).not.toHaveBeenCalled();

    // Start a second synth and click Cancel -> aborts cleanly without destructive toast
    let capturedSignal2: AbortSignal | undefined;
    mocks.search.mockResolvedValueOnce({
      results: [{ raw_data: '{"event":"login"}' }],
      total_count: 1,
      execution_time_ms: 2,
      fields: [],
    });
    mocks.forgeSynth.mockImplementationOnce(
      (_req: unknown, opts?: { signal?: AbortSignal }) => {
        capturedSignal2 = opts?.signal;
        return new Promise((_resolve, reject) => {
          opts?.signal?.addEventListener('abort', () => {
            const err = new Error('Request aborted') as Error & { code: string };
            err.code = 'ABORTED';
            reject(err);
          });
        });
      },
    );

    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));
    const cancelBtn = await screen.findByTestId('parser-etch-cancel-btn');
    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalledTimes(2));
    fireEvent.click(cancelBtn);
    expect(capturedSignal2?.aborted).toBe(true);
    await waitFor(() => expect(screen.queryByTestId('parser-etch-cancel-btn')).toBeNull());
    expect(onApplyEtchDraft).not.toHaveBeenCalled();

    // Unmount mid-flight aborts cleanly
    unmount();
  });

  it('uses current pasteInput rather than stale pasteResults when edited or cleared without Re-test (P1-2)', async () => {
    mocks.permissions = new Set(['search:execute', 'parsers:create', 'log_sources:edit']);
    const matched = makeMatchedParse('storage.buckets.update');
    const fallback = makeFallbackParse('Deleted svc');
    mocks.testVrl
      .mockResolvedValueOnce(matched)
      .mockResolvedValueOnce(fallback)
      .mockResolvedValue(matched);
    mocks.forgeSynth.mockResolvedValue(synthSuccessResp);

    const onApplyEtchDraft = vi.fn();
    renderLab({ onApplyEtchDraft });

    fireEvent.click(screen.getByTestId('parser-source-select'));
    fireEvent.click(await screen.findByRole('option', { name: 'Paste raw logs' }));

    const textarea = screen.getByTestId('parser-paste-textarea');
    fireEvent.change(textarea, {
      target: { value: `${matched.input}\n${fallback.input}` },
    });
    fireEvent.click(screen.getByTestId('parser-paste-test-btn'));
    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe('2 events, 1 matched a rule'),
    );

    // Edit textarea to replace the old fallback with a brand-new sample WITHOUT clicking Re-test
    const freshSample = '{"protoPayload":{"methodName":"fresh.untested.op"}}';
    fireEvent.change(textarea, {
      target: { value: `${matched.input}\n${freshSample}` },
    });

    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));
    await waitFor(() =>
      expect(mocks.forgeSynth).toHaveBeenCalledWith(
        expect.objectContaining({
          // Must send the new untested sample (prioritized) + current matched sample, NEVER deleted fallback!
          samples: [freshSample, matched.input],
          promote: false,
        }),
        expect.anything(),
      ),
    );

    // Now clear the textarea completely without clicking Re-test -> must NOT send stale pasteResults,
    // must auto-fetch live samples and seed pasteInput for paste re-test (P1-2 + P3-3)!
    mocks.forgeSynth.mockClear();
    mocks.search.mockResolvedValueOnce({
      results: [{ raw_data: 'watchdog endpoint=FetchedLive; success=true' }],
      total_count: 1,
      execution_time_ms: 4,
      fields: [],
    });

    fireEvent.change(textarea, { target: { value: '' } });
    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));

    await waitFor(() =>
      expect(mocks.forgeSynth).toHaveBeenCalledWith(
        expect.objectContaining({
          samples: ['watchdog endpoint=FetchedLive; success=true'],
          promote: false,
        }),
        expect.anything(),
      ),
    );
    await waitFor(() =>
      expect((textarea as HTMLTextAreaElement).value).toBe(
        'watchdog endpoint=FetchedLive; success=true',
      ),
    );
  });

  it('blocks rapid synchronous double-clicks from spawning duplicate synth jobs (P2-2)', async () => {
    mocks.permissions = new Set(['search:execute', 'parsers:create', 'log_sources:edit']);
    const fallback = makeFallbackParse('Auth service');
    mocks.testVrlLive.mockResolvedValueOnce([{ input: fallback.input, new_parse: fallback }]);

    let resolveSynth!: (val: typeof synthSuccessResp) => void;
    mocks.forgeSynth.mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveSynth = resolve;
        }),
    );

    renderLab({ onApplyEtchDraft: vi.fn() });
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() => expect(screen.getByTestId('parser-event-row-0')).toBeTruthy());

    const btn = screen.getByTestId('parser-draft-etch-btn');
    // Two synchronous clicks in the same tick before React flushes disabled state
    fireEvent.click(btn);
    fireEvent.click(btn);

    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalledTimes(1));
    resolveSynth(synthSuccessResp);
  });

  it('preserves Etch auto-retest results when synthesizedVrl equals baselineVrl and isDraftMode flips true->false (P2-4)', async () => {
    mocks.permissions = new Set(['search:execute', 'parsers:create', 'log_sources:edit']);
    const matched = makeMatchedParse('storage.buckets.update');
    const baselineVrl = '.class_uid = 6003';
    mocks.testVrlLive
      .mockResolvedValueOnce([{ input: matched.input, new_parse: matched }])
      .mockResolvedValueOnce([{ input: matched.input, new_parse: matched }]);
    mocks.forgeSynth.mockResolvedValueOnce({
      ...synthSuccessResp,
      parser_vrl: baselineVrl,
    });

    const { rerender } = renderLab({
      vrlCode: '.class_uid = 9999',
      currentDeployedVrl: baselineVrl,
      deployedBaselineVrl: baselineVrl,
      isDraftMode: true,
      onApplyEtchDraft: (nextVrl) => {
        // Parent updates vrlCode to match baselineVrl, flipping isDraftMode true -> false
        rerender(
          <CapabilitiesContext.Provider value={ENTERPRISE_CAPS}>
            <ParserTestLab
              vrlCode={nextVrl}
              sourceType="gcp_logging"
              sourceName="GCP Logging"
              currentDeployedVrl={undefined}
              deployedBaselineVrl={baselineVrl}
              isDraftMode={false}
              onApplyEtchDraft={vi.fn()}
            />
          </CapabilitiesContext.Provider>,
        );
      },
    });

    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() => expect(screen.getByTestId('parser-event-row-0')).toBeTruthy());

    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));

    await waitFor(() =>
      expect(mocks.toast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Etch draft matches the live parser' }),
      ),
    );
    // Auto-retest result MUST survive the isDraftMode true -> false transition!
    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe('1 event, matched a rule'),
    );
  });

  it('keeps multiline pretty-printed JSON and XML events intact in Paste raw logs mode (P2-6)', async () => {
    const prettyJson = '{\n  "protoPayload": {\n    "methodName": "storage.buckets.update"\n  }\n}';
    const xmlEvent = '<Event>\n  <EventID>4624</EventID>\n</Event>';
    mocks.testVrl
      .mockResolvedValueOnce(makeMatchedParse('storage.buckets.update'))
      .mockResolvedValueOnce(makeMatchedParse('logon'));

    renderLab();
    fireEvent.click(screen.getByTestId('parser-source-select'));
    fireEvent.click(await screen.findByRole('option', { name: 'Paste raw logs' }));

    fireEvent.change(screen.getByTestId('parser-paste-textarea'), {
      target: { value: `${prettyJson}\n\n${xmlEvent}` },
    });
    fireEvent.click(screen.getByTestId('parser-paste-test-btn'));

    await waitFor(() => expect(mocks.testVrl).toHaveBeenCalledTimes(2));
    expect(mocks.testVrl).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({ sampleLog: prettyJson }),
    );
    expect(mocks.testVrl).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({ sampleLog: xmlEvent }),
    );
  });

  it('ALWAYS fetches and unions stratified live shapes + passes log_source_id even when 10 live Test Lab events are already loaded (NAN-6237)', async () => {
    mocks.permissions = new Set(['search:execute', 'melod:parser', 'parsers:view', 'parsers:create', 'log_sources:edit']);
    const loadedLive: LiveTestResult[] = [
      // 3 visible failing/fallback events + 7 matched events = 10 pre-loaded Test Lab rows
      ...Array.from({ length: 3 }, (_, i) => {
        const fb = makeFallbackParse(`WatchdogSvc-${i + 1}`);
        return { input: fb.input, new_parse: fb };
      }),
      ...Array.from({ length: 7 }, (_, i) => {
        const m = makeMatchedParse(`storage.buckets.op_${i + 1}`);
        return { input: m.input, new_parse: m };
      }),
    ];

    const natFlowSample = '{"logName":"projects/p1/logs/nat_flows","jsonPayload":{"connection":{"src_ip":"10.1.2.3"}}}';
    const vpcFlowSample = '{"logName":"projects/p1/logs/vpc_flows","jsonPayload":{"bytes_sent":"512"}}';
    const dnsSample = '{"logName":"projects/p1/logs/dns.googleapis.com","jsonPayload":{"queryName":"api.example.com"}}';

    mocks.testVrlLive
      .mockResolvedValueOnce(loadedLive)
      .mockResolvedValueOnce(loadedLive);
    mocks.forgeSamples.mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 6,
      unmatched_shapes_seen: 1,
      samples: [
        loadedLive[0].input, // overlap with loaded Test Lab problem event -> must dedupe!
        natFlowSample,
        loadedLive[3].input, // overlap with loaded matched event -> must dedupe!
        vpcFlowSample,
        dnsSample,
      ],
      shapes: [],
    });
    mocks.forgeSynth.mockResolvedValueOnce(synthSuccessResp);

    const onApplyEtchDraft = vi.fn();
    renderLab({
      logSourceId: 'lsrc_gcp_42',
      deployedBaselineVrl: '.class_uid = 6003',
      onApplyEtchDraft,
    });

    // 1. Load 10 live events in Test Lab first (the exact live state that previously skipped fetchForgeLiveSamples)
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() =>
      expect(screen.getByTestId('parser-test-summary').textContent).toBe('10 events, 7 matched a rule'),
    );

    // 2. Click "Fix with etch"
    fireEvent.click(screen.getByTestId('parser-fix-with-etch-banner-btn'));

    // Must STILL call /api/parsers/forge/samples with limit 256 and log_source_id!
    await waitFor(() =>
      expect(mocks.forgeSamples).toHaveBeenCalledWith(
        {
          source_type: 'gcp_logging',
          log_source_id: 'lsrc_gcp_42',
          mode: 'all',
          limit: 256,
        },
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );

    // Must union loaded Test Lab problems FIRST, then loaded matched, then unique stratified shapes,
    // AND pass log_source_id for backend additive IR evolution!
    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalledTimes(1));
    const [synthReq] = mocks.forgeSynth.mock.calls[0];
    expect(synthReq.log_source_id).toBe('lsrc_gcp_42');
    expect(synthReq.source_hint).toBe('gcp_logging');
    expect(synthReq.promote).toBe(false);
    // Exact visible failing Test Lab events are preserved FIRST:
    expect(synthReq.samples.slice(0, 3)).toEqual([
      loadedLive[0].input,
      loadedLive[1].input,
      loadedLive[2].input,
    ]);
    // All 7 loaded matched events + 3 new stratified shapes = 13 unique deduplicated samples
    expect(synthReq.samples).toHaveLength(13);
    expect(synthReq.samples).toContain(natFlowSample);
    expect(synthReq.samples).toContain(vpcFlowSample);
    expect(synthReq.samples).toContain(dnsSample);

    await waitFor(() =>
      expect(onApplyEtchDraft).toHaveBeenCalledWith(
        synthSuccessResp.parser_vrl,
        expect.objectContaining({
          samplesUsed: 13,
          shapesUsed: 6,
        }),
      ),
    );
    expect(mocks.toast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: 'Etch drafted a parser update',
        description: expect.stringContaining('Synthesized across 13 samples (6 event shapes).'),
      }),
    );
  });

  it('respects <=256 count and <=1.5 MiB byte limits on unioned samples while keeping paste-only mode isolated (NAN-6237)', async () => {
    mocks.permissions = new Set(['search:execute', 'parsers:view', 'parsers:create', 'log_sources:edit']);
    const visibleFallback = makeFallbackParse('VisibleFailure');
    mocks.testVrlLive
      .mockResolvedValueOnce([{ input: visibleFallback.input, new_parse: visibleFallback }])
      .mockResolvedValueOnce([{ input: visibleFallback.input, new_parse: visibleFallback }]);

    // Construct >256 samples AND >1.5 MiB total bytes + an oversized >128 KiB sample
    const oversizedLine = 'Z'.repeat(130 * 1024);
    const largeStratified = Array.from(
      { length: 280 },
      (_, i) => `{"shape":"s_${i}","pad":"${'a'.repeat(10 * 1024)}"}`,
    );
    mocks.forgeSamples.mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 280,
      unmatched_shapes_seen: 1,
      samples: [oversizedLine, ...largeStratified],
      shapes: [],
    });
    mocks.forgeSynth.mockResolvedValue(synthSuccessResp);

    renderLab({ logSourceId: 'lsrc_cap_1', onApplyEtchDraft: vi.fn() });

    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() => expect(screen.getByTestId('parser-event-row-0')).toBeTruthy());

    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));
    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalledTimes(1));

    const [liveReq] = mocks.forgeSynth.mock.calls[0];
    expect(liveReq.log_source_id).toBe('lsrc_cap_1');
    expect(liveReq.samples[0]).toBe(visibleFallback.input);
    expect(liveReq.samples.length).toBeLessThanOrEqual(256);
    expect(liveReq.samples).not.toContain(oversizedLine);
    const encoder = new TextEncoder();
    const totalBytes = liveReq.samples.reduce(
      (sum: number, s: string) => sum + encoder.encode(s).byteLength,
      0,
    );
    expect(totalBytes).toBeLessThanOrEqual(1536 * 1024);

    // Switch to Paste raw logs with custom pasted text -> MUST NOT call forgeSamples, MUST still send log_source_id
    mocks.forgeSamples.mockClear();
    mocks.forgeSynth.mockClear();
    mocks.testVrl.mockResolvedValue(makeMatchedParse('pasted.op'));

    fireEvent.click(screen.getByTestId('parser-source-select'));
    fireEvent.click(await screen.findByRole('option', { name: 'Paste raw logs' }));
    const customPaste = '{"custom_paste":"only_this_line"}';
    fireEvent.change(screen.getByTestId('parser-paste-textarea'), {
      target: { value: customPaste },
    });

    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));
    await waitFor(() =>
      expect(mocks.forgeSynth).toHaveBeenCalledWith(
        {
          samples: [customPaste],
          source_hint: 'gcp_logging',
          log_source_id: 'lsrc_cap_1',
          promote: false,
        },
        expect.anything(),
      ),
    );
    expect(mocks.forgeSamples).not.toHaveBeenCalled();
  });

  it('skips /api/parsers/forge/samples without parsers:view (P1-2) and clears distinctShapesCount on search fallback (P3-2)', async () => {
    // 1. Missing parsers:view -> never fires guaranteed-403 /api/parsers/forge/samples
    mocks.permissions = new Set(['search:execute', 'parsers:create', 'log_sources:edit']);
    const fallback = makeFallbackParse('NoViewPerm');
    mocks.testVrlLive.mockResolvedValue([{ input: fallback.input, new_parse: fallback }]);
    mocks.forgeSynth.mockResolvedValueOnce(synthSuccessResp);

    const onApply1 = vi.fn();
    const { unmount } = renderLab({ logSourceId: 'lsrc_noview', onApplyEtchDraft: onApply1 });
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));
    await waitFor(() => expect(screen.getByTestId('parser-event-row-0')).toBeTruthy());
    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));

    await waitFor(() => expect(mocks.forgeSynth).toHaveBeenCalledTimes(1));
    expect(mocks.forgeSamples).not.toHaveBeenCalled();
    unmount();

    // 2. forgeSamples returns only oversized >128 KiB samples -> merge returns [], falls back to search,
    //    and distinctShapesCount MUST reset to 0 so stale shape counts are never reported.
    vi.clearAllMocks();
    mocks.permissions = new Set(['search:execute', 'parsers:view', 'parsers:create', 'log_sources:edit']);
    mocks.forgeSamples.mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 9,
      unmatched_shapes_seen: 3,
      samples: ['X'.repeat(130 * 1024)],
      shapes: [],
    });
    mocks.search.mockResolvedValueOnce({
      results: [{ raw_data: '{"fallback":"from_search"}' }],
      total_count: 1,
      execution_time_ms: 3,
      fields: [],
    });
    mocks.forgeSynth.mockResolvedValueOnce(synthSuccessResp);
    mocks.testVrlLive.mockResolvedValueOnce([]);

    const onApply2 = vi.fn();
    renderLab({ logSourceId: 'lsrc_reset', onApplyEtchDraft: onApply2 });
    fireEvent.click(screen.getByTestId('parser-draft-etch-btn'));

    await waitFor(() => expect(onApply2).toHaveBeenCalledTimes(1));
    expect(onApply2.mock.calls[0][1]).not.toHaveProperty('shapesUsed');
    expect(mocks.toast).toHaveBeenCalledWith(
      expect.objectContaining({
        description: expect.not.stringContaining('event shape'),
      }),
    );
  });

  it('stacks long `was ...` change notes underneath the value without shrink-0 horizontal competition (NAN-6279)', async () => {
    const longPrevResources = [
      {
        type: 'secrets_store.secrets',
        uid: '8d3833def4567890abcdef1234567890',
        name: 'nano_google-ai-studio_default',
      },
    ];
    const longNextResources = [
      {
        type: 'secrets_store.secrets',
        uid: '8d3833def4567890abcdef1234567890',
        name: 'nano_google-ai-studio_default',
        data: { comment: 'Managed by AI Gateway' },
      },
    ];
    const comparePayload: LiveTestResult[] = [
      {
        input: '{"resource":{"type":"secrets_store.secrets"}}',
        new_parse: {
          ...makeMatchedParse('access'),
          output: {
            ...makeMatchedParse('access').output,
            resources: longNextResources,
          },
        },
        current_parse: {
          ...makeMatchedParse('access'),
          output: {
            ...makeMatchedParse('access').output,
            resources: longPrevResources,
          },
        },
      },
    ];
    mocks.testVrlLive.mockResolvedValueOnce(comparePayload);

    renderLab({ currentDeployedVrl: '. = .', isDraftMode: true });
    fireEvent.click(screen.getByTestId('parser-fetch-events-btn'));

    const firstRow = await screen.findByTestId('parser-event-row-0');
    const wasNote = within(firstRow).getByText(/^was \[\{"type":"secrets_store\.secrets"/);
    expect(wasNote.tagName).toBe('DIV');
    expect(wasNote.className).not.toContain('shrink-0');
    expect(wasNote.className).toContain('[overflow-wrap:anywhere]');
    // Stacked inside the same `min-w-0 flex-1` column as the field value.
    expect(wasNote.parentElement?.className).toContain('min-w-0');
    expect(wasNote.parentElement?.className).toContain('flex-1');
  });
});
