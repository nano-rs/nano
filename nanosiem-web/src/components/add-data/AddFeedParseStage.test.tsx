// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { createRef, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { ParserSampleTest } from '@/lib/parser-repair';
import { AddFeedParseStage, type AddFeedParseStageProps } from './AddFeedParseStage';
import { AddFeedReviewStage } from './AddFeedReviewStage';
import { computeDeployGate } from './deploy-gate';

const editorPropsSpy = vi.fn();
const apiMocks = vi.hoisted(() => ({
  getSourceTypes: vi.fn<() => Promise<Array<[string, number]>>>(),
  search: vi.fn<() => Promise<{ results: Array<Record<string, unknown>> }>>(),
  forgeSamples: vi.fn(),
  toast: vi.fn(),
  permissions: new Set<string>(['search:execute', 'parsers:view']),
}));

vi.mock('@/components/editor/VrlEditor', () => ({
  VrlEditor: (props: {
    value: string;
    onChange: (v: string) => void;
    readOnly?: boolean;
    highlightedLine?: number | null;
    highlightSeq?: number;
  }) => {
    editorPropsSpy(props);
    return (
      <textarea
        aria-label="VRL"
        data-highlighted-line={props.highlightedLine ?? ''}
        data-highlight-seq={props.highlightSeq ?? 0}
        value={props.value}
        readOnly={props.readOnly}
        onChange={(e) => props.onChange(e.target.value)}
      />
    );
  },
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1' },
    hasPermission: (perm: string) => apiMocks.permissions.has(perm),
  }),
}));

vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: apiMocks.toast }),
}));

vi.mock('@/lib/api', () => ({
  api: {
    getSchemaFields: async () => ({ schema: 'ocsf', fields: [] }),
    getSourceTypes: apiMocks.getSourceTypes,
    search: apiMocks.search,
    parsersForge: {
      samples: apiMocks.forgeSamples,
    },
  },
}));

beforeEach(() => {
  apiMocks.permissions = new Set(['search:execute', 'parsers:view']);
  apiMocks.getSourceTypes.mockReset().mockResolvedValue([['palo_alto', 42]]);
  apiMocks.search.mockReset().mockResolvedValue({ results: [] });
  apiMocks.forgeSamples.mockReset().mockResolvedValue({
    source_type: '',
    mode: 'all',
    source: 'empty',
    total_shapes_seen: 0,
    unmatched_shapes_seen: 0,
    samples: [],
    shapes: [],
  });
  apiMocks.toast.mockReset();
});

afterEach(() => {
  cleanup();
  editorPropsSpy.mockReset();
  localStorage.removeItem('add-feed-side-pane-collapsed');
});

const SAMPLE_VRL = [
  '. = parse_json!(.message)',
  '.class_uid = 4001',
  '.class_name = "Network Activity"',
  '.src_endpoint.ip = del(.src_ip)',
].join('\n');

const SAMPLE_TESTS: ParserSampleTest[] = [
  {
    name: 'sample 1',
    input: '{"src_ip":"10.0.0.5","action":"allow"}',
    status: 'pass',
    extracted: 4,
    output: {
      class_uid: 4001,
      class_name: 'Network Activity',
      src_endpoint: { ip: '10.0.0.5' },
      unmapped: { action: 'allow' },
    },
  },
  {
    name: 'sample 2',
    input: 'unrecognized syslog payload without rule match',
    status: 'pass',
    extracted: 2,
    output: {
      class_uid: 0,
      class_name: 'Base Event',
      message: 'unrecognized syslog payload without rule match',
    },
  },
  {
    name: 'sample 3',
    input: 'not-json{{{',
    status: 'fail',
    extracted: 0,
    error: 'function call error for "parse_json": invalid JSON',
  },
];

function ParseHarness(overrides: Partial<AddFeedParseStageProps> = {}) {
  const {
    entryPath: initialEntryPath,
    sampleText: initialSampleText,
    vrl: initialVrl,
    sidePane: initialSidePane,
    ...restOverrides
  } = overrides;
  const [entryPath, setEntryPath] = useState<'paste' | 'existing' | 'manual'>(
    initialEntryPath ?? 'paste',
  );
  const [sampleText, setSampleText] = useState(
    initialSampleText ?? SAMPLE_TESTS.map((t) => t.input).join('\n'),
  );
  const [vrl, setVrl] = useState(initialVrl ?? SAMPLE_VRL);
  const [sidePane, setSidePane] = useState<'diag' | 'tests' | 'ai'>(initialSidePane ?? 'tests');
  const [pivtMessage, setPivtMessage] = useState('');

  const props: AddFeedParseStageProps = {
    headingRef: createRef<HTMLHeadingElement>(),
    canUseParserAi: false,
    entryPath,
    setEntryPath,
    sampleText,
    setSampleText,
    sampleCount: 3,
    vrl,
    setVrl,
    genState: 'idle',
    genElapsedMs: 0,
    genStatus: '',
    onRegenerate: vi.fn(),
    onCancelGenerate: vi.fn(),
    forgingOcsf: false,
    promotingOcsf: false,
    forgeElapsedMs: 0,
    forgeResult: null,
    onForgeOcsf: vi.fn().mockResolvedValue(undefined),
    onOpenAgentBundle: vi.fn(),
    onValidate: vi.fn().mockResolvedValue(true),
    isValidating: false,
    isTesting: false,
    onRunTests: vi.fn(),
    sidePane,
    setSidePane,
    diagReveal: 0,
    feedId: 'pan_traffic',
    sourceName: 'Palo Alto Traffic',
    validation: { diagnostics: [], syntaxValid: true, errorMessages: [] },
    tests: SAMPLE_TESTS,
    pivtMessage,
    setPivtMessage,
    onSendPivt: vi.fn(),
    pivtPending: false,
    assist: {
      suggestion: null,
      applySuggestion: vi.fn(),
      applyCheck: null,
      repair: { status: 'idle' },
      hasProblems: false,
      onRepair: vi.fn(),
      onCancelRepair: vi.fn(),
      onUndoRepair: vi.fn(),
      onEditYourself: vi.fn(),
      canOpenAiSettings: false,
      editorFocus: 0,
    },
    draftSaved: true,
    receivedEvents: 0,
    loadingReceived: false,
    onLoadReceived: vi.fn(),
    repairNotice: null,
    onUseBeforeRepair: vi.fn(),
    onKeepRepairAttempt: vi.fn(),
    ...restOverrides,
  };

  return <AddFeedParseStage {...props} />;
}

function renderWithProviders(ui: React.ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('AddFeedParseStage (NAN-6209 full-width + honest Test Lab)', () => {
  it('renders full-width without narrow max-w page traps and uses responsive wide panes', () => {
    renderWithProviders(<ParseHarness />);

    const col = screen.getByTestId('parse-step-column');
    expect(col.className).toContain('w-full');
    expect(col.className).not.toContain('max-w-[1160px]');
    expect(col.className).not.toContain('mx-auto');

    const panes = screen.getByTestId('parse-panes');
    expect(panes.className).toContain('minmax(420px,46%)');
    expect(panes.className).not.toContain('280px');
  });

  it('classifies matched, Base Event fallback, and errored events honestly and wires line jump + Fix with etch', () => {
    const onForgeOcsf = vi.fn().mockResolvedValue(undefined);
    renderWithProviders(<ParseHarness onForgeOcsf={onForgeOcsf} />);

    // Honest summary bar (never fake-passes Base Event fallback)
    const summary = screen.getByTestId('parser-test-summary');
    expect(summary.getAttribute('data-matched')).toBe('1');
    expect(summary.getAttribute('data-fallback')).toBe('1');
    expect(summary.getAttribute('data-errored')).toBe('1');
    expect(summary.getAttribute('data-total')).toBe('3');
    expect(summary.textContent).toContain('3 events, 1 matched a rule');

    // Individual event statuses: green matched, amber Base Event no rule, red Parse error
    const status0 = screen.getByTestId('parser-event-status-0');
    expect(status0.textContent).toBe('Network Activity');
    expect(status0.className).toContain('text-success');

    const status1 = screen.getByTestId('parser-event-status-1');
    expect(status1.textContent).toBe('Base Event, no rule');
    expect(status1.className).toContain('text-warning');

    const status2 = screen.getByTestId('parser-event-status-2');
    expect(status2.textContent).toBe('Parse error');
    expect(status2.className).toContain('text-destructive');

    // First 2 rows auto-expanded, showing separated unmapped fields and clickable line N pills
    const row0 = screen.getByTestId('parser-event-row-0');
    const unmappedTerm = within(row0).getByText('Unmapped fields');
    expect(unmappedTerm.parentElement?.textContent).toContain('Unmapped fields (1)');
    const lineBtn = within(row0).getByRole('button', {
      name: /Show line 4, which sets src_endpoint\.ip/,
    });
    fireEvent.click(lineBtn);

    const vrlEditor = screen.getByLabelText('VRL');
    expect(vrlEditor.getAttribute('data-highlighted-line')).toBe('4');
    expect(Number(vrlEditor.getAttribute('data-highlight-seq'))).toBeGreaterThan(0);

    // Inline Fix with etch button triggers synthesis
    fireEvent.click(screen.getByTestId('parse-fix-with-etch-banner-btn'));
    expect(onForgeOcsf).toHaveBeenCalledWith(false);
  });

  it('surfaces grounded Diagnostics with ln line:col, Show line jump, and Show the event handoff', () => {
    renderWithProviders(
      <ParseHarness
        sidePane="diag"
        validation={{
          syntaxValid: false,
          errorMessages: ['error[E103]: unhandled fallible assignment'],
          diagnostics: [
            {
              severity: 'error',
              code: 'E103',
              line: 2,
              col: 10,
              message: 'unhandled fallible assignment',
            },
          ],
        }}
      />,
    );

    const diagList = screen.getByTestId('parser-diagnostics-list');
    // Preserves ln line:col for E2E parity + Show line N jump button
    expect(diagList.textContent).toContain('ln 2:10');
    // Tailored AddFeed fallback copy: no phantom unmatched filter, no pivt mention when AI disabled
    expect(diagList.textContent).not.toContain('Filter to unmatched events');
    expect(diagList.textContent).not.toContain('ask pivt');
    fireEvent.click(screen.getByTestId('diag-show-line-2'));
    expect(screen.getByLabelText('VRL').getAttribute('data-highlighted-line')).toBe('2');

    // Show the event switches back to Tests and expands that event
    fireEvent.click(screen.getByTestId('diag-show-event-1'));
    expect(screen.getByTestId('parser-event-row-1')).toBeTruthy();
  });

  it('P2-2: disables all etch triggers while pivt repair or generation is running', () => {
    renderWithProviders(
      <ParseHarness
        assist={{
          suggestion: null,
          applySuggestion: vi.fn(),
          applyCheck: null,
          repair: { status: 'running', attempt: 1, phase: 'asking', beforeVrl: SAMPLE_VRL },
          hasProblems: true,
          onRepair: vi.fn(),
          onCancelRepair: vi.fn(),
          onUndoRepair: vi.fn(),
          onEditYourself: vi.fn(),
          canOpenAiSettings: false,
          editorFocus: 0,
        }}
      />,
    );

    expect((screen.getByTestId('forge-ocsf-btn') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('parse-fix-with-etch-banner-btn') as HTMLButtonElement).disabled).toBe(true);

    cleanup();
    renderWithProviders(<ParseHarness sidePane="diag" genState="streaming" />);

    expect((screen.getByTestId('forge-ocsf-btn') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('diag-fix-with-etch-btn') as HTMLButtonElement).disabled).toBe(true);
  });

  it('P2-1: SamplesExisting never claims loaded on empty/error and ignores stale out-of-order picks', async () => {
    apiMocks.getSourceTypes.mockResolvedValue([
      ['source_a', 10],
      ['source_b', 20],
    ]);
    let resolveA!: (v: { results: Array<Record<string, unknown>> }) => void;
    let resolveB!: (v: { results: Array<Record<string, unknown>> }) => void;
    apiMocks.search
      .mockImplementationOnce(() => new Promise((r) => { resolveA = r; }))
      .mockImplementationOnce(() => new Promise((r) => { resolveB = r; }))
      .mockResolvedValueOnce({ results: [] })
      .mockRejectedValueOnce(new Error('search failed'));

    const setSampleText = vi.fn();
    renderWithProviders(<ParseHarness entryPath="existing" setSampleText={setSampleText} />);

    const btnA = await screen.findByRole('button', { name: /source_a/ });
    const btnB = screen.getByRole('button', { name: /source_b/ });

    // Start slow pick A (waits for fallback search to start), then faster pick B; B completes with nested event.raw_data, then stale A resolves later.
    fireEvent.click(btnA);
    await waitFor(() => expect(apiMocks.search).toHaveBeenCalledTimes(1));
    fireEvent.click(btnB);
    await waitFor(() => expect(apiMocks.search).toHaveBeenCalledTimes(2));
    resolveB({ results: [{ event: { raw_data: '{"from":"b"}' } }] });

    await waitFor(() => {
      expect(setSampleText).toHaveBeenCalledWith('{"from":"b"}');
      expect(screen.getByTestId('samples-existing-status').textContent).toContain('Loaded 1 event');
      expect(screen.getByRole('button', { name: 'Inspect raw samples' })).toBeTruthy();
    });

    // Stale A resolves late — must NOT overwrite B's samples or status.
    resolveA({ results: [{ raw_data: '{"from":"a"}' }] });
    await new Promise((r) => setTimeout(r, 20));
    expect(setSampleText).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('samples-existing-status').textContent).toContain('source_b');

    // Empty result clears loaded state and hides Inspect raw samples.
    fireEvent.click(btnA);
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'Inspect raw samples' })).toBeNull();
      expect(screen.getByTestId('samples-existing-status').textContent).not.toContain('Loaded');
    });

    // Error result also never claims loaded.
    fireEvent.click(btnB);
    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'Inspect raw samples' })).toBeNull();
      expect(screen.getByTestId('samples-existing-status').textContent).not.toContain('Loaded');
    });
  });

  it('keeps Paste samples, From data, and Write VRL entry modes cleanly accessible', () => {
    renderWithProviders(<ParseHarness />);

    // Default Paste samples shows raw samples textarea
    expect(screen.getByPlaceholderText(/timestamp/)).toBeTruthy();

    // Switch to From data
    fireEvent.click(screen.getByRole('button', { name: /From data/ }));
    expect(screen.getByText(/From recent ingest/)).toBeTruthy();

    // Switch to Write VRL
    fireEvent.click(screen.getByRole('button', { name: /Write VRL/ }));
    expect(screen.getByText('Expert mode')).toBeTruthy();
    expect(screen.getByRole('button', { name: /OCSF starter snippet/ })).toBeTruthy();
  });

  it('prefers stratified /api/parsers/forge/samples (limit 256) in SamplesExisting on OCSF (NAN-6237)', async () => {
    apiMocks.getSourceTypes.mockResolvedValue([['gcp_logging', 120]]);
    apiMocks.forgeSamples.mockResolvedValueOnce({
      source_type: 'gcp_logging',
      mode: 'all',
      source: 'live_catalog',
      total_shapes_seen: 3,
      unmatched_shapes_seen: 1,
      samples: [
        '{"logName":"nat_flows","src":"10.0.0.1"}',
        '{"logName":"vpc_flows","src":"10.0.0.2"}',
        '{"logName":"audit","method":"buckets.update"}',
      ],
      shapes: [],
    });

    const setSampleText = vi.fn();
    renderWithProviders(<ParseHarness entryPath="existing" setSampleText={setSampleText} />);

    fireEvent.click(await screen.findByRole('button', { name: /gcp_logging/ }));

    await waitFor(() =>
      expect(apiMocks.forgeSamples).toHaveBeenCalledWith(
        { source_type: 'gcp_logging', mode: 'all', limit: 256 },
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );
    await waitFor(() =>
      expect(setSampleText).toHaveBeenCalledWith(
        '{"logName":"nat_flows","src":"10.0.0.1"}\n{"logName":"vpc_flows","src":"10.0.0.2"}\n{"logName":"audit","method":"buckets.update"}',
      ),
    );
    expect(apiMocks.search).not.toHaveBeenCalled();
  });

  it('enforces parsers:view RBAC guard, rethrows fetch error when !canSearch, and forwards AbortSignal to search fallback (P1-2 / P3-3)', async () => {
    apiMocks.getSourceTypes.mockResolvedValue([['gcp_logging', 50]]);

    // 1. Neither parsers:view nor search:execute -> immediate Permission required toast, zero network calls
    apiMocks.permissions = new Set();
    const { unmount } = renderWithProviders(<ParseHarness entryPath="existing" />);
    fireEvent.click(await screen.findByRole('button', { name: /gcp_logging/ }));
    expect(apiMocks.toast).toHaveBeenCalledWith(
      expect.objectContaining({ title: 'Permission required', variant: 'destructive' }),
    );
    expect(apiMocks.forgeSamples).not.toHaveBeenCalled();
    expect(apiMocks.search).not.toHaveBeenCalled();
    unmount();

    // 2. parsers:view without search:execute -> non-abort error surfaces "Failed to fetch samples" (NOT "No samples")
    apiMocks.toast.mockClear();
    apiMocks.permissions = new Set(['parsers:view']);
    apiMocks.forgeSamples.mockRejectedValueOnce(new Error('backend 503 unavailable'));
    const viewOnly = renderWithProviders(<ParseHarness entryPath="existing" />);
    fireEvent.click(await screen.findByRole('button', { name: /gcp_logging/ }));
    await waitFor(() =>
      expect(apiMocks.toast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Failed to fetch samples',
          description: 'backend 503 unavailable',
          variant: 'destructive',
        }),
      ),
    );
    expect(apiMocks.search).not.toHaveBeenCalled();
    viewOnly.unmount();

    // 3. Fallback api.search receives AbortSignal (P3-3) and skips forgeSamples without parsers:view
    apiMocks.forgeSamples.mockClear();
    apiMocks.permissions = new Set(['search:execute']);
    apiMocks.search.mockResolvedValueOnce({ results: [{ raw_data: '{"from":"search"}' }] });
    renderWithProviders(<ParseHarness entryPath="existing" />);
    fireEvent.click(await screen.findByRole('button', { name: /gcp_logging/ }));
    await waitFor(() =>
      expect(apiMocks.search).toHaveBeenCalledWith(
        expect.any(Object),
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    );
    expect(apiMocks.forgeSamples).not.toHaveBeenCalled();
  });
});

describe('AddFeedReviewStage (NAN-6209 full-width dense redesign)', () => {
  it('renders full-width without narrow centered max-w or redundant "Will create:" boilerplate', () => {
    const gate = computeDeployGate({
      transport: 'push',
      strictOcsf: false,
      feedId: 'pan_traffic',
      name: 'Palo Alto Traffic',
      sourceConfigId: '',
      vrl: SAMPLE_VRL,
      syntaxValid: true,
      isValidating: false,
      errors: 0,
      warningMessages: [],
      sampleCount: 1,
      testsRun: true,
      isTesting: false,
      passingTests: 1,
      failingTests: 0,
      transportReady: null,
      connection: { activeTokens: 1, eventsReceived: 5 },
      namespaceValid: true,
      acknowledged: false,
    });

    renderWithProviders(
      <AddFeedReviewStage
        headingRef={createRef<HTMLHeadingElement>()}
        transport="push"
        gate={gate}
        onGateAction={vi.fn()}
        feedId="pan_traffic"
        name="Palo Alto Traffic"
        namespaceFull="default"
        timezone="UTC"
        category="network"
        vendor="Palo Alto"
        product="PAN-OS"
        description="Firewall traffic logs"
        vrl={SAMPLE_VRL}
        acceptWarnings={false}
        setAcceptWarnings={vi.fn()}
        showConfigDeployNeeded={false}
      />,
    );

    const review = screen.getByTestId('wizard-step-review');
    expect(review.className).toContain('w-full');
    expect(review.className).not.toContain('max-w-[1008px]');
    expect(review.className).not.toContain('mx-auto');
    expect(review.textContent).toContain('Review & publish');
    expect(review.textContent).not.toContain('Will create:');
    expect(screen.getByTestId('deploy-gate')).toBeTruthy();
  });
});
