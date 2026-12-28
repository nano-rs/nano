// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type ComponentType,
  type RefObject,
} from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Code,
  Database,
  FileText,
  Hammer,
  Info,
  Play,
  RefreshCw,
  Search as SearchIcon,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { VrlEditor, type VrlEditorRef } from '@/components/editor/VrlEditor';
import { OcsfValidationErrors } from '@/components/log-sources/OcsfGate';
import { extractFields } from '@/components/parser/TestResultRow';
import { VrlErrorText } from '@/components/parser/VrlErrorText';
import { Button } from '@/components/ui/button';
import { CodeBlock } from '@/components/ui/code-block';
import { MetaRow } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { StatusText } from '@/components/ui/status-text';
import { Term } from '@/components/ui/term';
import { InputGroup } from '@/components/ui/input-group';
import { useAuth } from '@/contexts/AuthContext';
import { useToast } from '@/hooks/use-toast';
import { useIsOcsfOptional, useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { formatElapsed } from '@/lib/melod-job-time';
import { api, type LogSourceVrlValidationResult, type VrlDiagnostic } from '@/lib/api';
import { fetchForgeLiveSamples, type ForgeSynthResponse } from '@/lib/api/parsers-forge';
import {
  FORGE_LIVE_SAMPLES_LIMIT,
  MAX_ETCH_SAMPLE_BYTES,
  MAX_ETCH_TOTAL_BYTES,
  boundEtchSamples,
  formatSamplesForTextarea,
  isAbortError,
} from '@/lib/fetch-source-samples';
import { nplFieldEquals } from '@/lib/npl-quote';
import { isIncompleteDraftStatus } from '@/lib/parser-draft-verdict';
import { MAX_REPAIR_ATTEMPTS, parserCheckProblems, type ParserSampleTest } from '@/lib/parser-repair';
import {
  buildEventFieldRows,
  buildVrlFieldLineIndex,
  classifyParserTestResult,
  computeParserDiagnostics,
  deriveEventTitle,
  summarizeParserResults,
  type DiagnosticEventInput,
  type EventClassification,
  type EventFieldRow,
  type ParserDiagnosticItem,
  type VrlFieldLineIndex,
} from '@/lib/parser-test-classification';
import { describeSampleSplit, detectWrappedLines, joinWrappedLines } from '@/lib/sample-wrap';
import { cn } from '@/lib/utils';
import { formatEventsCount, rawParserSample, type ApplyCheck, type ParserAssist } from './add-feed-types';

export interface AddFeedParseStageProps {
  headingRef: RefObject<HTMLHeadingElement | null>;
  canUseParserAi: boolean;
  entryPath: 'paste' | 'existing' | 'manual';
  setEntryPath: (v: 'paste' | 'existing' | 'manual') => void;
  sampleText: string;
  setSampleText: (v: string) => void;
  sampleCount: number;
  vrl: string;
  setVrl: (v: string) => void;
  genState: 'idle' | 'streaming' | 'done' | 'error';
  genElapsedMs: number;
  genStatus: string;
  onRegenerate: () => void;
  onCancelGenerate: () => void;
  forgingOcsf: boolean;
  promotingOcsf: boolean;
  forgeElapsedMs: number;
  forgeResult: ForgeSynthResponse | null;
  onForgeOcsf: (promote: boolean) => Promise<void>;
  onOpenAgentBundle: () => void;
  onValidate: () => Promise<boolean>;
  isValidating: boolean;
  isTesting?: boolean;
  onRunTests?: () => void;
  sidePane: 'diag' | 'tests' | 'ai';
  setSidePane: (v: 'diag' | 'tests' | 'ai') => void;
  diagReveal: number;
  feedId: string;
  sourceName: string;
  validation: { diagnostics: VrlDiagnostic[]; syntaxValid: boolean | null; errorMessages: string[] };
  tests: ParserSampleTest[];
  pivtMessage: string;
  setPivtMessage: (v: string) => void;
  onSendPivt: (msg: string) => void;
  pivtPending: boolean;
  assist: ParserAssist;
  draftSaved: boolean;
  receivedEvents: number;
  loadingReceived: boolean;
  onLoadReceived: () => void;
  repairNotice: string | null;
  onUseBeforeRepair: () => void;
  onKeepRepairAttempt: () => void;
}

interface NormalizedWizardTestEvent {
  test: ParserSampleTest;
  input: string;
  fields: Record<string, string>;
  classification: EventClassification;
  title: string;
}

function outcomeTextClass(outcome: EventClassification['outcome']): string {
  if (outcome === 'matched') return 'text-success';
  if (outcome === 'fallback') return 'text-warning';
  return 'text-destructive';
}

function fieldValueTextClass(tone: EventFieldRow['tone']): string {
  if (tone === 'fallback') return 'text-warning';
  if (tone === 'changed') return 'text-success';
  if (tone === 'removed') return 'text-destructive line-through';
  return 'text-foreground';
}

function initialExpandedIndices(count: number): Set<number> {
  const open = new Set<number>();
  for (let i = 0; i < Math.min(count, 2); i++) open.add(i);
  return open;
}

export function AddFeedParseStage(props: AddFeedParseStageProps) {
  const {
    headingRef,
    canUseParserAi,
    entryPath,
    setEntryPath,
    sampleText,
    setSampleText,
    sampleCount,
    vrl,
    setVrl,
    genState,
    genElapsedMs,
    genStatus,
    onRegenerate,
    onCancelGenerate,
    forgingOcsf,
    promotingOcsf,
    forgeElapsedMs,
    forgeResult,
    onForgeOcsf,
    onOpenAgentBundle,
    onValidate,
    isValidating,
    isTesting = false,
    onRunTests,
    sidePane,
    setSidePane,
    diagReveal,
    feedId,
    sourceName,
    validation,
    tests,
    pivtMessage,
    setPivtMessage,
    onSendPivt,
    pivtPending,
    assist,
    draftSaved,
    receivedEvents,
    loadingReceived,
    onLoadReceived,
    repairNotice,
    onUseBeforeRepair,
    onKeepRepairAttempt,
  } = props;

  const isOcsf = useIsOcsfOptional();
  const repairing = assist.repair.status === 'running';
  const editorRef = useRef<VrlEditorRef>(null);
  const eventListRef = useRef<HTMLDivElement>(null);

  const [highlightedLine, setHighlightedLine] = useState<number | null>(null);
  const [highlightSeq, setHighlightSeq] = useState(0);
  const [samplesCollapsed, setSamplesCollapsed] = useState(false);

  const handleHighlightLine = useCallback((line: number | null) => {
    setHighlightedLine(line);
    if (line !== null) {
      setHighlightSeq((n) => n + 1);
    }
  }, []);

  // Clear stale line highlights whenever the VRL source changes.
  useEffect(() => {
    setHighlightedLine(null);
  }, [vrl]);

  useEffect(() => {
    if (assist.editorFocus > 0) editorRef.current?.focus();
  }, [assist.editorFocus]);

  const [sidePaneCollapsed, setSidePaneCollapsedState] = useState<boolean>(
    () => typeof window !== 'undefined' && localStorage.getItem('add-feed-side-pane-collapsed') === '1',
  );
  const setSidePaneCollapsed = (v: boolean) => {
    setSidePaneCollapsedState(v);
    try {
      localStorage.setItem('add-feed-side-pane-collapsed', v ? '1' : '0');
    } catch {
      /* storage unavailable */
    }
  };

  useEffect(() => {
    if (!canUseParserAi && sidePane === 'ai') setSidePane('tests');
  }, [canUseParserAi, setSidePane, sidePane]);
  useEffect(() => {
    if (diagReveal > 0) setSidePaneCollapsedState(false);
  }, [diagReveal]);
  useEffect(() => {
    if (assist.repair.status !== 'idle') setSidePaneCollapsedState(false);
  }, [assist.repair.status]);

  // Expand the samples drawer automatically when switching into Paste/From data so the input is ready.
  useEffect(() => {
    if (entryPath === 'paste' || entryPath === 'existing') {
      setSamplesCollapsed(false);
    }
  }, [entryPath]);

  // Honest 3-way classification & VRL line lookup (NAN-6202)
  const lineIndex = useMemo(() => buildVrlFieldLineIndex(vrl), [vrl]);

  const normalizedEvents = useMemo<NormalizedWizardTestEvent[]>(() => {
    return tests.map((t, idx) => {
      const parseResult = {
        success: t.status === 'pass',
        output: t.output,
        error: t.error,
        schema_validation: t.schemaValidation,
      };
      const fields = extractFields(t.output);
      const classification = classifyParserTestResult(parseResult, { isOcsf });
      const input = t.input ?? '';
      const title = input
        ? deriveEventTitle(fields, input, idx)
        : t.name || `Event ${idx + 1}`;
      return {
        test: t,
        input,
        fields,
        classification,
        title,
      };
    });
  }, [isOcsf, tests]);

  const summary = useMemo(
    () =>
      summarizeParserResults(
        normalizedEvents.map((ev) => ({
          newParse: ev.classification,
        })),
      ),
    [normalizedEvents],
  );

  const validationResultForDiagnostics = useMemo<LogSourceVrlValidationResult | null>(() => {
    if (validation.syntaxValid === null && validation.diagnostics.length === 0 && validation.errorMessages.length === 0) {
      return null;
    }
    return {
      valid: validation.syntaxValid === true,
      errors: validation.errorMessages,
      diagnostics: validation.diagnostics,
    };
  }, [validation]);

  const diagnostics = useMemo<ParserDiagnosticItem[]>(() => {
    const diagEvents: DiagnosticEventInput[] = normalizedEvents.map((ev) => ({
      input: ev.input,
      parse: {
        success: ev.test.status === 'pass',
        output: ev.test.output,
        error: ev.test.error,
        schema_validation: ev.test.schemaValidation,
      },
      classification: ev.classification,
      fields: ev.fields,
    }));
    return computeParserDiagnostics({
      vrlCode: vrl,
      validationResult: validationResultForDiagnostics,
      events: diagEvents,
      isExtension: false,
    });
  }, [normalizedEvents, validationResultForDiagnostics, vrl]);

  const [expandedRows, setExpandedRows] = useState<Set<number>>(() => initialExpandedIndices(tests.length));
  const prevTestsRef = useRef<ParserSampleTest[]>(tests);
  useEffect(() => {
    if (prevTestsRef.current !== tests) {
      prevTestsRef.current = tests;
      setExpandedRows(initialExpandedIndices(tests.length));
    }
  }, [tests]);

  const handleToggleRow = (idx: number) => {
    setExpandedRows((prev) => {
      const next = new Set(prev);
      if (next.has(idx)) next.delete(idx);
      else next.add(idx);
      return next;
    });
  };

  const anyExpanded = expandedRows.size > 0;
  const handleToggleAllRows = () => {
    setExpandedRows(anyExpanded ? new Set() : new Set(normalizedEvents.map((_, i) => i)));
  };

  const handleShowEventFromDiag = (eventIndex: number) => {
    setSidePane('tests');
    setSidePaneCollapsed(false);
    setExpandedRows((prev) => {
      const next = new Set(prev);
      next.add(eventIndex);
      return next;
    });
    requestAnimationFrame(() => {
      const rowEl = eventListRef.current?.querySelector(`[data-event-row-idx="${eventIndex}"]`);
      if (rowEl && typeof rowEl.scrollIntoView === 'function') {
        rowEl.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      }
    });
  };

  const syntaxErrorCount = validation.diagnostics.filter((d) => d.severity === 'error').length;
  const displaySyntaxErrors = Math.max(1, syntaxErrorCount || validation.errorMessages.length);
  const errorDiagCount = diagnostics.filter((d) => d.severity === 'error').length;
  const problemDiagCount = diagnostics.filter((d) => d.severity === 'error' || d.severity === 'warning').length;
  const etchDisabled =
    sampleCount === 0 || forgingOcsf || promotingOcsf || repairing || genState === 'streaming';
  const pivtRepairDisabled = repairing || genState === 'streaming' || pivtPending || forgingOcsf;

  const testsTabTone: 'good' | 'warn' | 'danger' | null =
    summary.total === 0
      ? null
      : summary.errored > 0
        ? 'danger'
        : summary.fallback > 0
          ? 'warn'
          : 'good';

  const diagTabTone: 'good' | 'warn' | 'danger' | null =
    errorDiagCount > 0
      ? 'danger'
      : problemDiagCount > 0
        ? 'warn'
        : validation.syntaxValid === true
          ? 'good'
          : null;

  const tabs: Array<{
    id: 'tests' | 'diag' | 'ai';
    label: string;
    icon: ComponentType<{ className?: string }>;
    count: number | null;
    tone: 'good' | 'warn' | 'danger' | null;
  }> = [
    {
      id: 'tests',
      label: 'Tests',
      icon: Play,
      count: normalizedEvents.length > 0 ? normalizedEvents.length : null,
      tone: testsTabTone,
    },
    {
      id: 'diag',
      label: 'Diagnostics',
      icon: AlertTriangle,
      count: problemDiagCount > 0 ? problemDiagCount : null,
      tone: diagTabTone,
    },
    ...(canUseParserAi ? [{ id: 'ai' as const, label: 'pivt', icon: PivtIcon, count: null, tone: null }] : []),
  ];

  return (
    <section
      className="w-full flex-1 min-h-0 px-4 sm:px-6 lg:px-8 pt-4 pb-5 flex flex-col"
      data-testid="parse-step-column"
    >
      {/* Compact full-width header bar + 3-mode wizard entry switcher */}
      <div className="shrink-0 mb-3 flex flex-col gap-3 xl:flex-row xl:items-end xl:justify-between">
        <div className="min-w-0">
          <MetaRow className="gap-x-3 text-[11.5px] mb-0.5">
            {sourceName && <span className="text-muted-foreground truncate">{sourceName}</span>}
            {feedId && <span className="font-mono text-muted-foreground truncate">{feedId}</span>}
            <span className="text-muted-foreground">
              <Term id="ocsf">OCSF</Term> 1.10.0
            </span>
          </MetaRow>
          <h1
            ref={headingRef}
            tabIndex={-1}
            className="text-[22px] font-semibold tracking-tight leading-[28px] text-foreground focus:outline-none"
          >
            Sample and parse
          </h1>
          <p className="mt-0.5 text-[13px] text-muted-foreground">
            Provide sample events and build or verify your OCSF 1.10.0 VRL parser.
          </p>
        </div>

        {/* NAN-6109: samples stay locked while "Fix with pivt" tests against them. */}
        <fieldset disabled={repairing} className="contents" data-testid="parse-samples-lock">
          <SegmentedPath value={entryPath} onChange={setEntryPath} canUseParserAi={canUseParserAi} />
        </fieldset>
      </div>

      {repairNotice !== null && !repairing && (
        <div
          className="shrink-0 mb-3 rounded-md border border-border bg-card px-3.5 py-2.5 text-[12px] flex items-center gap-3 flex-wrap"
          role="status"
          data-testid="repair-interrupted"
        >
          <span className="flex-1 min-w-0 text-muted-foreground">
            <span className="text-foreground">pivt was still fixing this parser when you left. </span>
            This is its latest try. It did not keep going.
          </span>
          <Button size="sm" variant="outline" className="h-7 text-[11.5px]" onClick={onUseBeforeRepair}>
            Use the parser from before
          </Button>
          <Button size="sm" variant="ghost" className="h-7 text-[11.5px]" onClick={onKeepRepairAttempt}>
            Keep this one
          </Button>
        </div>
      )}

      {receivedEvents > 0 && (
        <div
          className="shrink-0 mb-3 flex items-center gap-2 rounded-md border border-border bg-card px-3.5 py-2 text-[12px]"
          data-testid="parse-received"
        >
          <Database className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} />
          <span className="text-muted-foreground">
            <span className="font-mono text-foreground tabular-nums">{receivedEvents.toLocaleString()}</span> events
            received as <span className="font-mono text-foreground/80">metadata.log_source={feedId}</span>
          </span>
          <div className="flex-1" />
          <Button
            variant="outline"
            size="sm"
            className="h-7 px-2.5 text-[11.5px]"
            disabled={loadingReceived || repairing}
            onClick={onLoadReceived}
          >
            {loadingReceived ? 'Loading…' : 'Use the 10 most recent as samples'}
          </Button>
        </div>
      )}

      {/* Main full-width 2-pane split: Left (Samples + VRL Editor) | Right (Honest Test Lab / Diagnostics / pivt) */}
      <div
        className={cn(
          'lg:flex-1 lg:min-h-[600px] grid gap-4 transition-[grid-template-columns] duration-150 ease-out',
          sidePaneCollapsed
            ? 'grid-cols-1 lg:grid-cols-[minmax(0,1fr)_44px] lg:grid-rows-[minmax(0,1fr)]'
            : 'grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(420px,46%)] xl:grid-cols-[minmax(0,1fr)_minmax(460px,46%)] 2xl:grid-cols-[minmax(0,1fr)_minmax(540px,45%)] lg:grid-rows-[minmax(0,1fr)]',
        )}
        data-testid="parse-panes"
      >
        {/* Left column: Raw Samples (collapsible/resizable) + VRL Editor */}
        <div className="flex flex-col min-w-0 min-h-0 gap-3">
          <fieldset disabled={repairing} className="shrink-0 min-w-0 m-0 p-0 border-0">
            {entryPath === 'paste' && (
              <SamplesPaste
                sampleText={sampleText}
                setSampleText={setSampleText}
                sampleCount={sampleCount}
                collapsed={samplesCollapsed}
                onToggleCollapse={() => setSamplesCollapsed((c) => !c)}
                onExpand={() => setSamplesCollapsed(false)}
              />
            )}
            {entryPath === 'existing' && (
              <SamplesExisting
                feedId={feedId}
                setSampleText={setSampleText}
                onSwitchToPaste={() => setEntryPath('paste')}
              />
            )}
            {entryPath === 'manual' && <SamplesManual feedId={feedId} />}
          </fieldset>

          {/* VRL Editor Card (matches redesigned LogSourceDetail VRL Editor) */}
          <div className="flex-1 min-h-[280px] lg:min-h-[280px] flex flex-col overflow-hidden rounded-md border border-border bg-background">
            <div className="shrink-0 min-h-[48px] flex flex-wrap items-center justify-between gap-2 border-b border-border bg-card/40 px-3.5 py-2">
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
                <h2 className="truncate font-mono text-[13px] font-medium text-foreground">
                  {feedId || 'parser'}.vrl
                </h2>
                {isValidating ? (
                  <span className="text-[12px] text-muted-foreground">Validating…</span>
                ) : validation.syntaxValid === true && syntaxErrorCount === 0 ? (
                  <span className="text-[12px] text-success" data-testid="vrl-syntax-status">
                    VRL syntax is valid
                  </span>
                ) : validation.syntaxValid === false || syntaxErrorCount > 0 ? (
                  <span className="text-[12px] text-destructive tabular-nums" data-testid="vrl-syntax-status">
                    {displaySyntaxErrors}{' '}
                    {displaySyntaxErrors === 1 ? 'syntax error' : 'syntax errors'}
                  </span>
                ) : null}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <Button
                  type="button"
                  variant={vrl.trim() ? 'outline' : 'default'}
                  size="sm"
                  className="h-7 gap-1.5 px-2.5 text-[12px] font-medium"
                  data-testid="forge-ocsf-btn"
                  onClick={() => void onForgeOcsf(false)}
                  disabled={etchDisabled}
                  title={
                    sampleCount === 0
                      ? 'Add at least one sample event to run etch'
                      : 'Synthesize and 5-Gate verify an OCSF 1.10.0 parser with etch'
                  }
                >
                  {forgingOcsf ? (
                    <LoadingIcon variant="parse" className="w-3.5 h-3.5" />
                  ) : (
                    <Hammer className="w-3.5 h-3.5" strokeWidth={1.5} />
                  )}
                  {forgingOcsf ? 'Etching…' : vrl.trim() ? 'Re-run etch' : 'Run etch'}
                </Button>
                {canUseParserAi && !vrl.trim() && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 gap-1.5 px-2.5 text-[12px] font-medium"
                    onClick={onRegenerate}
                    disabled={genState === 'streaming' || repairing || forgingOcsf}
                  >
                    <PivtIcon className="w-3.5 h-3.5 text-primary" />
                    {genState === 'streaming' ? 'Generating…' : 'Generate with pivt'}
                  </Button>
                )}
                {canUseParserAi && draftSaved && assist.hasProblems && (
                  <Button
                    type="button"
                    variant="default"
                    size="sm"
                    className="h-7 gap-1.5 px-2.5 text-[12px] font-medium"
                    onClick={assist.onRepair}
                    disabled={pivtRepairDisabled}
                    data-testid="parser-fix-with-pivt"
                  >
                    <PivtIcon className="w-3.5 h-3.5" />
                    {repairing ? 'Fixing…' : 'Fix with pivt'}
                  </Button>
                )}
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-7 gap-1.5 px-2.5 text-[12px] font-medium"
                  onClick={() => void onValidate()}
                  disabled={isValidating || forgingOcsf || !vrl.trim()}
                >
                  {isValidating ? (
                    <LoadingIcon variant="parse" className="w-3.5 h-3.5" />
                  ) : (
                    <Check className="w-3.5 h-3.5" strokeWidth={1.5} />
                  )}
                  {isValidating ? 'Validating…' : 'Validate'}
                </Button>
                {(forgeResult || sampleCount > 0) && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 gap-1.5 px-2.5 text-[12px] font-medium"
                    data-testid="vrl-agent-bundle-btn"
                    onClick={onOpenAgentBundle}
                    disabled={forgingOcsf}
                    title="Copy a secret-redacted handoff prompt with samples and diagnostics to finish this parser in an external coding agent"
                  >
                    <Terminal className="w-3.5 h-3.5" strokeWidth={1.5} />
                    Hand off to agent
                  </Button>
                )}
              </div>
            </div>

            {/* etch synthesis progress banner */}
            {(forgingOcsf || promotingOcsf) && (
              <div
                data-testid="add-feed-etch-progress"
                className="shrink-0 border-b border-border bg-primary/[0.04] px-3.5 py-2"
              >
                <div className="flex items-center gap-2">
                  <LoadingIcon variant="parse" className="w-3.5 h-3.5 text-primary shrink-0" />
                  <span className="text-[12px] font-medium text-foreground">
                    {promotingOcsf
                      ? 'etch is synthesizing, 5-Gate verifying, and promoting live into spool…'
                      : `etch is synthesizing & 5-Gate verifying an OCSF 1.10.0 parser from ${sampleCount} ${sampleCount === 1 ? 'sample' : 'samples'}…`}
                  </span>
                  <span className="ml-auto text-[11px] font-mono text-muted-foreground tabular-nums">
                    {formatElapsed(forgeElapsedMs)}
                  </span>
                </div>
                <div className="text-[11px] text-muted-foreground mt-0.5">
                  Usually takes 10 to 60 s depending on sample complexity.
                </div>
              </div>
            )}

            {/* etch 5-Gate verification result banner */}
            {forgeResult && !forgingOcsf && !promotingOcsf && (
              <div
                data-testid="add-feed-forge-result"
                className="shrink-0 border-b border-border bg-card/60 px-3.5 py-2 flex flex-wrap items-center gap-3 text-[11.5px]"
              >
                <ShieldCheck
                  className={cn(
                    'w-3.5 h-3.5 shrink-0',
                    forgeResult.verification.passed ? 'text-success' : 'text-warning',
                  )}
                  strokeWidth={1.5}
                />
                <span className="font-mono text-foreground font-medium">{forgeResult.parser_name}</span>
                <span className="text-muted-foreground">
                  OCSF <span className="font-mono">{forgeResult.ocsf_version}</span>
                </span>
                <StatusText
                  tone={forgeResult.verification.passed ? 'success' : 'danger'}
                  dot={!forgeResult.verification.passed}
                >
                  {forgeResult.verification.passed ? '5-Gate Pass' : '5-Gate Failed'}
                </StatusText>
                <span className="text-muted-foreground">
                  coverage{' '}
                  <span className="font-mono tabular-nums">
                    {(forgeResult.verification.entity_coverage_score * 100).toFixed(0)}%
                  </span>
                </span>
                <span className="text-muted-foreground">{forgeResult.backend_used}</span>
                {forgeResult.promoted && (
                  <StatusText tone="success" className="ml-auto">
                    Parser live
                  </StatusText>
                )}
              </div>
            )}

            {/* Generation progress */}
            {canUseParserAi && genState === 'streaming' && (
              <div className="shrink-0 border-b border-border bg-primary/[0.04] px-3.5 py-2">
                <div className="flex items-center gap-2">
                  <LoadingIcon variant="parse" className="w-3.5 h-3.5 text-primary" />
                  <span className="text-[12px] text-foreground">pivt is drafting VRL from your samples</span>
                  <span className="text-[11px] font-mono text-muted-foreground tabular-nums">
                    {formatElapsed(genElapsedMs)}
                  </span>
                  <div className="flex-1" />
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-6 px-2 text-[11.5px]"
                    onClick={onCancelGenerate}
                  >
                    Cancel
                  </Button>
                </div>
                <div className="text-[11px] font-mono text-muted-foreground mt-1">{genStatus}</div>
                <div className="text-[11px] text-muted-foreground/75 mt-0.5">
                  Can take several minutes; runs on the server.
                </div>
              </div>
            )}

            {canUseParserAi && genState === 'done' && isIncompleteDraftStatus(genStatus) && (
              <div
                data-testid="parser-draft-incomplete"
                className="shrink-0 border-b border-border bg-destructive/[0.06] px-3.5 py-2 flex items-start gap-2"
              >
                <AlertTriangle className="w-3.5 h-3.5 mt-0.5 text-destructive shrink-0" strokeWidth={1.5} />
                <div className="min-w-0">
                  <div className="text-[12px] text-foreground">
                    Draft incomplete: review the failing samples before publishing
                  </div>
                  <div className="text-[11px] font-mono text-muted-foreground mt-0.5 break-words">{genStatus}</div>
                </div>
              </div>
            )}

            <div className="flex-1 min-h-0 min-w-0 bg-background">
              <VrlEditor
                ref={editorRef}
                value={vrl}
                onChange={setVrl}
                readOnly={repairing}
                highlightedLine={highlightedLine}
                highlightSeq={highlightSeq}
                className="h-full rounded-none"
                placeholder="# Generated VRL will appear here"
              />
            </div>
          </div>
        </div>

        {/* Right column: Redesigned Honest Test Lab / Diagnostics / pivt */}
        <aside
          aria-label="Parsed output and diagnostics"
          className={cn(
            'flex flex-col min-w-0 min-h-0 overflow-hidden rounded-md border border-border bg-card',
            sidePaneCollapsed ? 'h-auto lg:h-full' : 'h-[520px] lg:h-full',
          )}
        >
          {sidePaneCollapsed ? (
            <div className="flex flex-col items-center py-2.5 gap-1.5">
              <button
                type="button"
                onClick={() => setSidePaneCollapsed(false)}
                title="Expand panel"
                className="w-7 h-7 rounded-md hover:bg-muted flex items-center justify-center text-muted-foreground hover:text-foreground"
              >
                <ChevronLeft className="w-3.5 h-3.5" strokeWidth={1.5} />
              </button>
              <div className="w-5 h-px bg-border my-1" />
              {tabs.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => {
                    setSidePane(t.id);
                    setSidePaneCollapsed(false);
                  }}
                  title={t.label}
                  className={cn(
                    'w-7 h-7 rounded-md flex items-center justify-center transition-colors',
                    sidePane === t.id ? 'bg-muted' : 'hover:bg-muted/60',
                  )}
                >
                  <t.icon
                    className={cn(
                      'w-3.5 h-3.5',
                      t.tone === 'good' && 'text-success',
                      t.tone === 'warn' && 'text-warning',
                      t.tone === 'danger' && 'text-destructive',
                      !t.tone && 'text-muted-foreground',
                    )}
                  />
                </button>
              ))}
            </div>
          ) : (
            <>
              <div className="shrink-0 min-h-[48px] flex flex-wrap items-center justify-between gap-2 border-b border-border px-3.5 py-2">
                <div className="flex items-center gap-1">
                  {tabs.map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      aria-pressed={sidePane === t.id}
                      onClick={() => setSidePane(t.id)}
                      className={cn(
                        'h-8 px-3 rounded-md text-[12.5px] font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap',
                        sidePane === t.id
                          ? 'bg-muted text-foreground'
                          : 'text-muted-foreground hover:text-foreground',
                      )}
                    >
                      <span>{t.label}</span>
                      {t.count !== null && (
                        <span
                          className={cn(
                            'font-mono text-[11px] tabular-nums',
                            t.tone === 'good' && 'text-success',
                            t.tone === 'warn' && 'text-warning',
                            t.tone === 'danger' && 'text-destructive',
                            !t.tone && 'text-muted-foreground',
                          )}
                        >
                          {t.count}
                        </span>
                      )}
                    </button>
                  ))}
                </div>

                <div className="flex items-center gap-1.5">
                  {sidePane === 'tests' && onRunTests && entryPath !== 'manual' && vrl.trim() && sampleCount > 0 && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={isTesting || isValidating || forgingOcsf || repairing}
                      onClick={onRunTests}
                      className="h-7 gap-1.5 px-2.5 text-[11.5px] font-medium"
                      data-testid="parse-retest-btn"
                    >
                      {isTesting ? (
                        <LoadingIcon variant="parse" className="w-3 h-3" />
                      ) : (
                        <Play className="w-3 h-3" strokeWidth={1.5} />
                      )}
                      {isTesting ? 'Testing…' : 'Re-test'}
                    </Button>
                  )}
                  <button
                    type="button"
                    onClick={() => setSidePaneCollapsed(true)}
                    title="Collapse panel"
                    className="w-7 h-7 rounded-md hover:bg-muted flex items-center justify-center text-muted-foreground hover:text-foreground"
                  >
                    <ChevronRight className="w-3.5 h-3.5" strokeWidth={1.5} />
                  </button>
                </div>
              </div>

              {sidePane === 'tests' && (
                <TestsLabPane
                  events={normalizedEvents}
                  summary={summary}
                  isOcsf={isOcsf}
                  isTesting={isTesting}
                  sampleCount={sampleCount}
                  forgingOcsf={forgingOcsf}
                  etchDisabled={etchDisabled}
                  onForgeOcsf={() => void onForgeOcsf(false)}
                  expandedRows={expandedRows}
                  anyExpanded={anyExpanded}
                  onToggleRow={handleToggleRow}
                  onToggleAllRows={handleToggleAllRows}
                  lineIndex={lineIndex}
                  highlightedLine={highlightedLine}
                  onHighlightLine={handleHighlightLine}
                  eventListRef={eventListRef}
                />
              )}

              {sidePane === 'diag' && (
                <DiagPane
                  diagnostics={diagnostics}
                  rawDiagnostics={validation.diagnostics}
                  syntaxValid={validation.syntaxValid}
                  testedCount={normalizedEvents.length}
                  matchedCount={summary.matched}
                  isOcsf={isOcsf}
                  sampleCount={sampleCount}
                  forgingOcsf={forgingOcsf}
                  etchDisabled={etchDisabled}
                  canUseParserAi={canUseParserAi}
                  canFixWithPivt={canUseParserAi && draftSaved && assist.hasProblems}
                  pivtRepairDisabled={pivtRepairDisabled}
                  onShowLine={(line) => handleHighlightLine(line)}
                  onShowEvent={handleShowEventFromDiag}
                  onRunEtch={() => void onForgeOcsf(false)}
                  onFixWithPivt={assist.onRepair}
                />
              )}

              {canUseParserAi && sidePane === 'ai' && (
                <AiPane
                  message={pivtMessage}
                  setMessage={setPivtMessage}
                  onSend={onSendPivt}
                  pending={pivtPending}
                  assist={assist}
                  vrl={vrl}
                  draftSaved={draftSaved}
                />
              )}
            </>
          )}
        </aside>
      </div>
    </section>
  );
}

function SegmentedPath({
  value,
  onChange,
  canUseParserAi,
}: {
  value: 'paste' | 'existing' | 'manual';
  onChange: (v: 'paste' | 'existing' | 'manual') => void;
  canUseParserAi: boolean;
}) {
  const opts = [
    {
      id: 'paste' as const,
      label: 'Paste samples',
      icon: FileText,
      hint: canUseParserAi ? 'Recommended: pivt drafts the parser' : 'Recommended: validate against samples',
    },
    { id: 'existing' as const, label: 'From data', icon: Database, hint: 'Use logs already arriving' },
    { id: 'manual' as const, label: 'Write VRL', icon: Code, hint: 'Skip samples, expert mode' },
  ];
  return (
    <div className="rounded-md border border-border bg-card p-1 grid grid-cols-3 gap-1 shrink-0 xl:w-[540px]">
      {opts.map((o) => (
        <button
          key={o.id}
          type="button"
          onClick={() => onChange(o.id)}
          className={cn(
            'px-2.5 py-1.5 rounded-sm text-left transition-colors min-w-0',
            value === o.id
              ? 'bg-muted text-foreground'
              : 'hover:bg-muted/40 text-muted-foreground hover:text-foreground',
          )}
        >
          <div className="flex items-center gap-1.5">
            <o.icon
              className={cn('w-3.5 h-3.5 shrink-0', value === o.id ? 'text-primary' : 'text-muted-foreground')}
              strokeWidth={1.5}
            />
            <span className="text-[12px] font-medium truncate">{o.label}</span>
          </div>
          <div className="text-[10.5px] text-muted-foreground mt-0.5 truncate">{o.hint}</div>
        </button>
      ))}
    </div>
  );
}

function SamplesPaste({
  sampleText,
  setSampleText,
  sampleCount,
  collapsed,
  onToggleCollapse,
  onExpand,
}: {
  sampleText: string;
  setSampleText: (v: string) => void;
  sampleCount: number;
  collapsed: boolean;
  onToggleCollapse: () => void;
  onExpand: () => void;
}) {
  const { toast } = useToast();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const handleUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const raw = String(reader.result ?? '');
      const MAX_LINES = 50;
      const lines = raw.split(/\r?\n/);
      const nonEmpty = lines.filter((l) => l.trim()).length;
      const truncated = nonEmpty > MAX_LINES;
      const text = truncated ? lines.filter((l) => l.trim()).slice(0, MAX_LINES).join('\n') : raw;
      setSampleText(text);
      onExpand();
      if (truncated) {
        toast({
          title: 'Trimmed to first 50 lines',
          description: `${file.name} had ${nonEmpty} lines; using the first ${MAX_LINES}.`,
        });
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const wrap = useMemo(() => detectWrappedLines(sampleText), [sampleText]);

  return (
    <div className="rounded-md border border-border bg-background overflow-hidden flex flex-col">
      <div className="shrink-0 flex items-center gap-2 px-3.5 h-9 border-b border-border bg-card/40">
        <button
          type="button"
          onClick={onToggleCollapse}
          aria-expanded={!collapsed}
          className="inline-flex items-center gap-1.5 text-left min-w-0 hover:text-foreground focus-visible:outline-none"
        >
          <ChevronDown
            className={cn(
              'w-3.5 h-3.5 text-muted-foreground shrink-0 transition-transform duration-150',
              collapsed && '-rotate-90',
            )}
            strokeWidth={1.5}
          />
          <FileText className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} />
          <SectionLabel as="div">Raw samples (any format)</SectionLabel>
        </button>
        <span className="text-[11px] text-muted-foreground tabular-nums">
          {sampleCount} sample{sampleCount === 1 ? '' : 's'}
        </span>
        {collapsed && sampleCount > 0 && (
          <span
            className="hidden sm:inline text-[11px] text-muted-foreground/75 truncate tabular-nums"
            data-testid="sample-split"
          >
            {describeSampleSplit(sampleText, sampleCount)}
          </span>
        )}
        <div className="flex-1" />
        <input
          ref={fileInputRef}
          type="file"
          accept=".txt,.json,.ndjson,.csv,.log,text/*"
          onChange={handleUpload}
          className="hidden"
        />
        <button
          type="button"
          onClick={() => fileInputRef.current?.click()}
          className="text-[11.5px] font-medium text-muted-foreground hover:text-primary shrink-0"
        >
          Upload file
        </button>
      </div>

      {!collapsed && (
        <>
          <textarea
            value={sampleText}
            onChange={(e) => setSampleText(e.target.value)}
            spellCheck={false}
            placeholder={'{"timestamp":"2026-04-26T14:21:08Z","event_type":"login",...}\n<134>Apr 26 14:21:08 host sshd[1234]: Accepted password for ...'}
            className="min-h-[120px] h-[156px] max-h-[240px] w-full resize-y bg-transparent px-3.5 py-2.5 font-mono text-[12px] leading-[1.55] text-foreground placeholder:text-muted-foreground/60 focus:outline-none scrollbar-thin"
          />
          {wrap.continuations.length > 0 && (
            <div
              className="shrink-0 flex items-center gap-2 px-3.5 py-1.5 border-t border-warning/30 bg-warning/[0.04] text-[11px]"
              data-testid="sample-wrapped"
            >
              <AlertTriangle className="w-3.5 h-3.5 text-warning shrink-0" strokeWidth={1.5} />
              <span className="text-foreground/85">
                {wrap.continuations.length} wrapped line{wrap.continuations.length === 1 ? '' : 's'} would be sent as
                separate events.
              </span>
              <div className="flex-1" />
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-6 px-2 text-[11px]"
                onClick={() => setSampleText(joinWrappedLines(sampleText, wrap))}
              >
                Join wrapped lines
              </Button>
            </div>
          )}
          <div className="shrink-0 flex flex-wrap items-center gap-x-3 gap-y-1 px-3.5 py-1.5 border-t border-border bg-card/30 text-[11px] text-muted-foreground">
            <span className="tabular-nums" data-testid="sample-split">
              {describeSampleSplit(sampleText, sampleCount)}
            </span>
            <span className="inline-flex items-center gap-1 text-muted-foreground/80 ml-auto">
              <Info className="w-3 h-3 shrink-0" strokeWidth={1.5} />
              <span>Paste 5 to 10 representative events. JSON arrays auto-split.</span>
            </span>
          </div>
        </>
      )}
    </div>
  );
}

function SamplesExisting({
  feedId,
  setSampleText,
  onSwitchToPaste,
}: {
  feedId: string;
  setSampleText: (v: string) => void;
  onSwitchToPaste: () => void;
}) {
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const isOcsf = useIsOcsfOptional();
  const canSearch = hasPermission('search:execute');
  const canViewParsers = hasPermission('parsers:view');
  const sourceField = useSchemaFieldMap().field('logSource');
  const [rows, setRows] = useState<Array<{ st: string; events: number }>>([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState('');
  const [selected, setSelected] = useState<string | null>(null);
  const [loadedSource, setLoadedSource] = useState<{ st: string; count: number } | null>(null);
  const [fetchingSamples, setFetchingSamples] = useState(false);
  const refreshSeqRef = useRef(0);
  const pickSeqRef = useRef(0);
  const pickAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const refreshSeq = refreshSeqRef;
    const pickSeq = pickSeqRef;
    return () => {
      refreshSeq.current += 1;
      pickSeq.current += 1;
      pickAbortRef.current?.abort();
      pickAbortRef.current = null;
    };
  }, []);

  const refresh = useCallback(async () => {
    const seq = ++refreshSeqRef.current;
    setLoading(true);
    try {
      const result = await api.getSourceTypes();
      if (refreshSeqRef.current !== seq) return;
      setRows(result.map(([st, events]) => ({ st, events })));
    } catch (err) {
      if (refreshSeqRef.current !== seq) return;
      toast({
        title: 'Failed to load source types',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    } finally {
      if (refreshSeqRef.current === seq) setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const filtered = rows.filter((r) => r.st.toLowerCase().includes(filter.toLowerCase()));
  const showEmpty = !loading && rows.length === 0;

  const handlePick = useCallback(
    async (st: string) => {
      const canUseForgeSamples =
        isOcsf && canViewParsers && typeof api.parsersForge?.samples === 'function';
      if (!canUseForgeSamples && !canSearch) {
        toast({
          title: 'Permission required',
          description: 'You need search:execute to pull sample events from ingest.',
          variant: 'destructive',
        });
        return;
      }
      const seq = ++pickSeqRef.current;
      pickAbortRef.current?.abort();
      const ctrl = new AbortController();
      pickAbortRef.current = ctrl;
      setSelected(st);
      setLoadedSource(null);
      setFetchingSamples(true);
      try {
        const filterExpr = nplFieldEquals(sourceField, st);
        if (canUseForgeSamples) {
          try {
            const liveShapes = await fetchForgeLiveSamples(
              {
                source_type: st,
                mode: 'all',
                limit: FORGE_LIVE_SAMPLES_LIMIT,
              },
              { signal: ctrl.signal },
            );
            if (pickSeqRef.current !== seq || ctrl.signal.aborted) return;
            const bounded = boundEtchSamples(liveShapes?.samples ?? [], {
              maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
              maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
              maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
            });
            if (bounded.length > 0) {
              setSampleText(formatSamplesForTextarea(bounded));
              setLoadedSource({ st, count: bounded.length });
              toast({
                title: 'Samples loaded',
                description: `${bounded.length} event${bounded.length === 1 ? '' : 's'} from ${filterExpr}`,
              });
              return;
            }
          } catch (forgeErr) {
            if (pickSeqRef.current !== seq || ctrl.signal.aborted || isAbortError(forgeErr)) return;
            if (!canSearch) {
              throw forgeErr;
            }
            // Fall through gracefully to raw search below when permitted.
          }
        }
        if (!canSearch) {
          setLoadedSource(null);
          toast({
            title: 'No samples',
            description: `No live shapes found for ${filterExpr}.`,
            variant: 'destructive',
          });
          return;
        }
        const now = new Date();
        const yesterday = new Date(now.getTime() - 24 * 60 * 60 * 1000);
        const response = await api.search(
          {
            query: `${filterExpr} | fields raw_data, message`,
            time_range: { start: yesterday.toISOString(), end: now.toISOString() },
            limit: 10,
            skip_field_stats: true,
          },
          { signal: ctrl.signal },
        );
        if (pickSeqRef.current !== seq || ctrl.signal.aborted) return;
        const samples = (response.results ?? [])
          .map((event) => rawParserSample(event as Record<string, unknown>))
          .filter((s) => s.trim().length > 0);
        if (samples.length === 0) {
          setLoadedSource(null);
          toast({
            title: 'No samples',
            description: `No events found for ${filterExpr}.`,
            variant: 'destructive',
          });
          return;
        }
        setSampleText(samples.join('\n'));
        setLoadedSource({ st, count: samples.length });
        toast({
          title: 'Samples loaded',
          description: `${samples.length} event${samples.length === 1 ? '' : 's'} from ${filterExpr}`,
        });
      } catch (err) {
        if (pickSeqRef.current !== seq || ctrl.signal.aborted || isAbortError(err)) return;
        setLoadedSource(null);
        toast({
          title: 'Failed to fetch samples',
          description: err instanceof Error ? err.message : 'Unknown error',
          variant: 'destructive',
        });
      } finally {
        if (pickSeqRef.current === seq) {
          if (pickAbortRef.current === ctrl) {
            pickAbortRef.current = null;
          }
          setFetchingSamples(false);
        }
      }
    },
    [canSearch, canViewParsers, isOcsf, setSampleText, sourceField, toast],
  );

  return (
    <div className="rounded-md border border-border bg-background overflow-hidden flex flex-col">
      <div className="shrink-0 flex items-center gap-2 px-3.5 h-9 border-b border-border bg-card/40">
        <Database className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
        <SectionLabel as="div">From recent ingest (last 24h)</SectionLabel>
        <div className="flex-1" />
        <button
          type="button"
          onClick={() => void refresh()}
          className="text-[11.5px] font-medium text-muted-foreground hover:text-primary inline-flex items-center gap-1"
        >
          <RefreshCw className={cn('w-3 h-3', loading && 'animate-spin')} strokeWidth={1.5} />
          Refresh
        </button>
      </div>
      <div className="px-3.5 py-2 border-b border-border">
        <InputGroup icon={SearchIcon} className="max-w-[420px]">
          <input
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Search source types…"
            className="h-8 w-full rounded-md border border-input bg-card pr-2 text-[12px] text-foreground focus:border-primary focus:outline-none"
          />
        </InputGroup>
      </div>
      <div className="max-h-[168px] overflow-auto scrollbar-thin">
        {loading && <div className="px-3.5 py-5 text-center text-[12px] text-muted-foreground">Loading…</div>}
        {showEmpty && (
          <div className="px-4 py-5 text-center">
            <div className="text-[12.5px] text-foreground/85 mb-1">No source types found</div>
            <div className="text-[11.5px] text-muted-foreground leading-relaxed">
              Start ingesting logs first, or switch to <span className="font-mono">Paste samples</span>.
            </div>
          </div>
        )}
        {!loading &&
          !showEmpty &&
          filtered.map((row) => (
            <button
              key={row.st}
              type="button"
              onClick={() => void handlePick(row.st)}
              className={cn(
                'w-full flex items-center gap-2 px-3.5 py-1.5 border-b border-border last:border-b-0 text-left',
                selected === row.st ? 'bg-primary/[0.08]' : 'hover:bg-muted/40',
              )}
            >
              <span
                className={cn(
                  'w-1.5 h-1.5 rounded-full shrink-0',
                  selected === row.st ? 'bg-primary' : 'bg-muted-foreground/60',
                )}
              />
              <span className="font-mono text-[12px] text-foreground flex-1 truncate">{row.st}</span>
              <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                {formatEventsCount(row.events) ?? row.events}
              </span>
            </button>
          ))}
        {!loading && !showEmpty && filtered.length === 0 && (
          <div className="px-3.5 py-4 text-center text-[11.5px] text-muted-foreground/70">No matches</div>
        )}
      </div>
      <div className="shrink-0 flex items-center justify-between gap-2 px-3.5 py-1.5 border-t border-border bg-card/30 text-[11px] text-muted-foreground">
        <span className="truncate" data-testid="samples-existing-status">
          {fetchingSamples ? (
            'Fetching 10 most-recent events…'
          ) : loadedSource ? (
            <>
              Loaded <span className="tabular-nums">{loadedSource.count}</span>{' '}
              {loadedSource.count === 1 ? 'event' : 'events'} (
              <span className="font-mono">
                {sourceField}={loadedSource.st}
              </span>
              )
            </>
          ) : (
            <>
              Click a log source to pull 10 sample events
              {feedId ? (
                <>
                  {' '}
                  for <span className="font-mono">{feedId}</span>
                </>
              ) : null}
            </>
          )}
        </span>
        {loadedSource && !fetchingSamples && (
          <button
            type="button"
            onClick={onSwitchToPaste}
            className="text-[11.5px] font-medium text-primary hover:underline shrink-0"
          >
            Inspect raw samples
          </button>
        )}
      </div>
    </div>
  );
}

function SamplesManual({ feedId }: { feedId: string }) {
  const [showSnippet, setShowSnippet] = useState(false);
  return (
    <div className="rounded-md border border-border bg-card px-3.5 py-2.5">
      <div className="flex flex-wrap items-center gap-2.5">
        <AlertTriangle className="w-3.5 h-3.5 text-warning shrink-0" strokeWidth={1.5} />
        <span className="text-[12.5px] font-medium text-foreground">Expert mode</span>
        <span className="text-[12px] text-muted-foreground flex-1 min-w-0">
          Write an <Term id="ocsf">OCSF</Term> 1.10.0 <Term id="vrl">VRL</Term> transform by hand. Without samples,
          publish warns but does not block.
        </span>
        <button
          type="button"
          onClick={() => setShowSnippet((s) => !s)}
          aria-expanded={showSnippet}
          className="text-[12px] font-medium text-primary hover:underline shrink-0"
        >
          {showSnippet ? 'Hide starter snippet' : 'OCSF starter snippet'}
        </button>
      </div>
      {showSnippet && (
        <div className="mt-2.5 pt-2.5 border-t border-border">
          <CodeBlock
            language="vrl"
            code={`# Minimum OCSF 1.10.0 fields: metadata.log_source, class_uid, and time
."metadata.log_source" = "${feedId || '<feed_id>'}"
# 0 = Base Event (use a concrete class when known, e.g. 3002 Authentication, 4001 Network, 6003 API Activity)
.class_uid = 0
.time = parse_timestamp!(.message, format: "%+")`}
            copyable
            borderless
            wrap={false}
            preClassName="p-0 bg-transparent text-[11.5px]"
          />
        </div>
      )}
    </div>
  );
}

function TestsLabPane({
  events,
  summary,
  isOcsf,
  isTesting,
  sampleCount,
  forgingOcsf,
  etchDisabled,
  onForgeOcsf,
  expandedRows,
  anyExpanded,
  onToggleRow,
  onToggleAllRows,
  lineIndex,
  highlightedLine,
  onHighlightLine,
  eventListRef,
}: {
  events: NormalizedWizardTestEvent[];
  summary: ReturnType<typeof summarizeParserResults>;
  isOcsf: boolean;
  isTesting: boolean;
  sampleCount: number;
  forgingOcsf: boolean;
  etchDisabled: boolean;
  onForgeOcsf: () => void;
  expandedRows: Set<number>;
  anyExpanded: boolean;
  onToggleRow: (idx: number) => void;
  onToggleAllRows: () => void;
  lineIndex: VrlFieldLineIndex;
  highlightedLine: number | null;
  onHighlightLine: (line: number | null) => void;
  eventListRef: RefObject<HTMLDivElement | null>;
}) {
  if (events.length === 0) {
    return (
      <div className="flex-1 min-h-0 overflow-y-auto scrollbar-thin px-5 py-10 text-center">
        {isTesting ? (
          <div className="inline-flex items-center gap-2 text-[12.5px] text-muted-foreground">
            <LoadingIcon variant="parse" className="w-3.5 h-3.5 text-primary" />
            <span>Running samples against VRL…</span>
          </div>
        ) : (
          <p className="text-[12.5px] leading-relaxed text-muted-foreground max-w-[360px] mx-auto">
            Add sample logs and run <strong className="font-medium text-foreground">etch</strong> or write VRL to
            inspect parsed {isOcsf ? 'OCSF fields' : 'fields'} and rule matches.
          </p>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-1 min-h-0 flex-col overflow-hidden">
      {/* Honest rule-match summary bar (matches ParserTestLab) */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-x-4 gap-y-1.5 border-b border-border/60 px-4 py-2 text-[12.5px]">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <p
            className="text-muted-foreground"
            data-testid="parser-test-summary"
            data-passed={summary.matched}
            data-matched={summary.matched}
            data-fallback={summary.fallback}
            data-errored={summary.errored}
            data-total={summary.total}
          >
            {summary.text}
          </p>
          {summary.errorLabel && (
            <span className="font-medium text-destructive">{summary.errorLabel}</span>
          )}
          {summary.fallback > 0 && sampleCount > 0 && (
            <button
              type="button"
              onClick={onForgeOcsf}
              disabled={etchDisabled}
              data-testid="parse-fix-with-etch-banner-btn"
              className="inline-flex items-center gap-1 font-medium text-primary hover:text-primary/80 transition-colors disabled:opacity-50"
            >
              {forgingOcsf ? (
                <>
                  <LoadingIcon variant="parse" className="h-3 w-3" />
                  Etching…
                </>
              ) : (
                'Fix with etch'
              )}
            </button>
          )}
        </div>

        <button
          type="button"
          onClick={onToggleAllRows}
          aria-expanded={anyExpanded}
          data-testid="parser-toggle-expand-all"
          className="font-medium text-primary hover:text-primary/80 transition-colors"
        >
          {anyExpanded ? 'Collapse all' : 'Expand all'}
        </button>
      </div>

      {/* Expandable honest event cards */}
      <div
        ref={eventListRef}
        tabIndex={0}
        role="region"
        aria-label="Parsed events"
        className="flex-1 min-h-0 overflow-y-auto scroll-pt-11 scrollbar-thin"
      >
        {events.map((event, idx) => (
          <WizardParserEventRow
            key={idx}
            event={event}
            index={idx}
            expanded={expandedRows.has(idx)}
            onToggle={() => onToggleRow(idx)}
            lineIndex={lineIndex}
            highlightedLine={highlightedLine}
            onHighlightLine={onHighlightLine}
          />
        ))}
      </div>
    </div>
  );
}

function WizardParserEventRow({
  event,
  index,
  expanded,
  onToggle,
  lineIndex,
  highlightedLine,
  onHighlightLine,
}: {
  event: NormalizedWizardTestEvent;
  index: number;
  expanded: boolean;
  onToggle: () => void;
  lineIndex: VrlFieldLineIndex;
  highlightedLine: number | null;
  onHighlightLine: (line: number | null) => void;
}) {
  const { rows, totalCount } = useMemo(
    () =>
      buildEventFieldRows({
        newFields: event.fields,
        classification: event.classification,
        lineIndex,
        showLineLinks: true,
        onlyChanges: false,
      }),
    [event.classification, event.fields, lineIndex],
  );

  const canonicalRows = useMemo(
    () => rows.filter((r) => !r.key.startsWith('unmapped.')),
    [rows],
  );
  const unmappedRows = useMemo(
    () => rows.filter((r) => r.key.startsWith('unmapped.')),
    [rows],
  );

  const displayCount = totalCount > 0 ? totalCount : event.test.extracted;
  const countLabel = `${displayCount} ${displayCount === 1 ? 'field' : 'fields'}`;

  return (
    <article
      className="border-t border-border first:border-t-0"
      data-testid={`parser-event-row-${index}`}
      data-event-row-idx={index}
    >
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={expanded}
        className="sticky top-0 z-10 flex min-h-[42px] w-full items-center gap-2.5 bg-card px-4 py-2 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring"
      >
        <ChevronDown
          aria-hidden="true"
          strokeWidth={1.5}
          className={cn(
            'h-3.5 w-3.5 shrink-0 text-muted-foreground transition-transform duration-150 motion-reduce:transition-none',
            !expanded && '-rotate-90',
          )}
        />
        <span className="min-w-0 flex-1 truncate text-[13px] font-semibold text-foreground">
          {event.title}
        </span>
        <span
          className={cn(
            'shrink-0 text-[12px] font-medium',
            outcomeTextClass(event.classification.outcome),
          )}
          data-testid={`parser-event-status-${index}`}
        >
          {event.classification.label}
        </span>
        <span className="shrink-0 text-[11.5px] tabular-nums text-muted-foreground">
          {countLabel}
        </span>
      </button>

      {expanded && (
        <div className="px-4 pb-3.5 pt-1">
          {event.input && (
            <p className="mb-2.5 max-h-[140px] overflow-y-auto scrollbar-thin rounded-md border border-border/60 bg-background px-3 py-2 font-mono text-[12px] leading-[1.55] text-muted-foreground [overflow-wrap:anywhere]">
              {event.input}
            </p>
          )}

          {event.test.schemaValidation && !event.test.schemaValidation.valid && (
            <div className="mb-2 rounded-md border border-destructive/30 bg-destructive/5">
              <OcsfValidationErrors validation={event.test.schemaValidation} />
            </div>
          )}

          {event.test.error && (!event.test.schemaValidation || event.test.schemaValidation.valid) && (
            <div className="mb-2">
              <VrlErrorText error={event.test.error} />
            </div>
          )}

          {rows.length === 0 ? (
            <p className="py-1 text-[12px] text-muted-foreground">No fields extracted.</p>
          ) : (
            <div className="space-y-3">
              {canonicalRows.length > 0 && (
                <div className="space-y-0.5">
                  {canonicalRows.map((row) => (
                    <ParsedFieldRow
                      key={row.key}
                      row={row}
                      highlightedLine={highlightedLine}
                      onHighlightLine={onHighlightLine}
                    />
                  ))}
                </div>
              )}

              {unmappedRows.length > 0 && (
                <div className={cn(canonicalRows.length > 0 && 'pt-2.5 border-t border-border/60')}>
                  <SectionLabel as="div" className="mb-1.5">
                    <Term id="unmapped-field">Unmapped fields</Term> ({unmappedRows.length})
                  </SectionLabel>
                  <div className="space-y-0.5">
                    {unmappedRows.map((row) => (
                      <ParsedFieldRow
                        key={row.key}
                        row={row}
                        highlightedLine={highlightedLine}
                        onHighlightLine={onHighlightLine}
                      />
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </article>
  );
}

function ParsedFieldRow({
  row,
  highlightedLine,
  onHighlightLine,
}: {
  row: EventFieldRow;
  highlightedLine: number | null;
  onHighlightLine: (line: number | null) => void;
}) {
  const isHighlighted = row.lineNumber !== null && highlightedLine === row.lineNumber;
  return (
    <div className="flex items-baseline gap-3 font-mono text-[12px] leading-[22px]">
      <span className="w-[180px] shrink-0 text-muted-foreground [overflow-wrap:anywhere] sm:w-[205px]">
        {row.key}
      </span>
      <span className={cn('min-w-0 flex-1 [overflow-wrap:anywhere]', fieldValueTextClass(row.tone))}>
        {row.value || <span className="text-muted-foreground/40">-</span>}
      </span>
      {row.lineNumber !== null && (
        <button
          type="button"
          onClick={() => onHighlightLine(isHighlighted ? null : row.lineNumber)}
          aria-label={`Show line ${row.lineNumber}, which sets ${row.key}`}
          className={cn(
            'shrink-0 rounded-sm px-1.5 text-[11.5px] leading-[20px] text-primary transition-colors hover:bg-primary/15',
            isHighlighted && 'bg-primary/20 font-medium',
          )}
        >
          line {row.lineNumber}
        </button>
      )}
    </div>
  );
}

function DiagPane({
  diagnostics,
  rawDiagnostics,
  syntaxValid,
  testedCount,
  matchedCount,
  isOcsf,
  sampleCount,
  forgingOcsf,
  etchDisabled,
  canUseParserAi,
  canFixWithPivt,
  pivtRepairDisabled,
  onShowLine,
  onShowEvent,
  onRunEtch,
  onFixWithPivt,
}: {
  diagnostics: ParserDiagnosticItem[];
  rawDiagnostics: VrlDiagnostic[];
  syntaxValid: boolean | null;
  testedCount: number;
  matchedCount: number;
  isOcsf: boolean;
  sampleCount: number;
  forgingOcsf: boolean;
  etchDisabled: boolean;
  canUseParserAi: boolean;
  canFixWithPivt: boolean;
  pivtRepairDisabled: boolean;
  onShowLine: (line: number) => void;
  onShowEvent: (eventIndex: number) => void;
  onRunEtch: () => void;
  onFixWithPivt: () => void;
}) {
  if (diagnostics.length === 0) {
    const hasRunChecks = syntaxValid !== null || testedCount > 0;
    if (!hasRunChecks) {
      return (
        <div className="flex-1 min-h-0 overflow-y-auto p-5 scrollbar-thin">
          <h3 className="text-[13.5px] font-semibold text-foreground">No diagnostics yet</h3>
          <p className="mt-1 text-[12.5px] leading-relaxed text-muted-foreground">
            Click <span className="font-medium text-foreground">Validate</span> or add sample logs to inspect VRL
            syntax{isOcsf ? ', OCSF compliance, and unmatched event shapes' : ' and parsed outputs'}.
          </p>
        </div>
      );
    }

    const detailParts: string[] = [];
    if (syntaxValid === true) detailParts.push('VRL syntax is valid');
    if (testedCount > 0) {
      detailParts.push(
        matchedCount === testedCount
          ? isOcsf
            ? `all ${testedCount} tested ${testedCount === 1 ? 'event' : 'events'} matched a rule and passed OCSF checks`
            : `all ${testedCount} tested ${testedCount === 1 ? 'event' : 'events'} parsed cleanly`
          : `${testedCount} tested ${testedCount === 1 ? 'event' : 'events'} checked`,
      );
    }

    return (
      <div className="flex-1 min-h-0 overflow-y-auto p-5 scrollbar-thin" data-testid="parser-diagnostics-clean">
        <h3 className="text-[13.5px] font-semibold text-foreground">No problems found</h3>
        <p className="mt-1 text-[12.5px] leading-relaxed text-muted-foreground">
          {detailParts.length > 0 ? `${detailParts.join(', ')}.` : 'VRL syntax is valid (0 errors, 0 warnings).'}
        </p>
      </div>
    );
  }

  return (
    <div
      className="flex-1 min-h-0 overflow-y-auto p-5 space-y-5 scrollbar-thin"
      data-testid="parser-diagnostics-list"
    >
      {diagnostics.map((diag) => {
        const rawMatch = diag.id.startsWith('vrl-diag-')
          ? rawDiagnostics[Number(diag.id.slice('vrl-diag-'.length))]
          : undefined;
        const line = rawMatch?.line ?? diag.line;
        const col = rawMatch?.col;
        const description =
          diag.kind === 'fallback'
            ? `${diag.description.replace(/\s*Filter to unmatched events or ask pivt to draft a rule\.?$/i, '')} ${
                canUseParserAi
                  ? 'Run etch or ask pivt to draft a rule for these samples.'
                  : 'Run etch or add a VRL branch for these samples.'
              }`
            : diag.description;

        return (
          <div key={diag.id} className="space-y-1.5 border-b border-border/60 pb-4 last:border-b-0 last:pb-0">
            <div className="flex flex-wrap items-baseline gap-2">
              <h3
                className={cn(
                  'text-[13.5px] font-semibold leading-snug',
                  diag.severity === 'error' ? 'text-destructive' : 'text-foreground',
                )}
              >
                {diag.title}
              </h3>
              {diag.severity === 'warning' && (
                <span className="text-[11.5px] font-medium text-warning">Warning</span>
              )}
              {line != null && (
                <span className="font-mono text-[11px] text-muted-foreground">
                  ln {line}
                  {col != null ? `:${col}` : ''}
                </span>
              )}
            </div>
            {diag.kind === 'vrl-syntax' ? (
              <pre className="whitespace-pre-wrap font-mono text-[12px] leading-relaxed text-muted-foreground [overflow-wrap:anywhere]">
                {description}
              </pre>
            ) : (
              <p className="text-[12.5px] leading-relaxed text-muted-foreground">{description}</p>
            )}
            <div className="flex flex-wrap items-center gap-4 pt-0.5">
              {line != null && (
                <button
                  type="button"
                  onClick={() => onShowLine(line)}
                  className="text-[12.5px] font-medium text-primary hover:text-primary/80 transition-colors"
                  data-testid={`diag-show-line-${line}`}
                >
                  Show line {line}
                </button>
              )}
              {diag.eventIndex != null && (
                <button
                  type="button"
                  onClick={() => onShowEvent(diag.eventIndex!)}
                  className="text-[12.5px] font-medium text-primary hover:text-primary/80 transition-colors"
                  data-testid={`diag-show-event-${diag.eventIndex}`}
                >
                  Show the event
                </button>
              )}
              {diag.kind === 'fallback' && sampleCount > 0 && (
                <button
                  type="button"
                  onClick={onRunEtch}
                  disabled={etchDisabled}
                  data-testid="diag-fix-with-etch-btn"
                  className="inline-flex items-center gap-1 text-[12.5px] font-medium text-primary hover:text-primary/80 transition-colors disabled:opacity-50"
                >
                  {forgingOcsf ? (
                    <>
                      <LoadingIcon variant="parse" className="h-3 w-3" />
                      Etching…
                    </>
                  ) : (
                    'Fix with etch'
                  )}
                </button>
              )}
              {diag.severity === 'error' && canFixWithPivt && (
                <button
                  type="button"
                  onClick={onFixWithPivt}
                  disabled={pivtRepairDisabled}
                  className="text-[12.5px] font-medium text-primary hover:text-primary/80 transition-colors disabled:opacity-50"
                >
                  Fix with pivt
                </button>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}

function AiPane({
  message,
  setMessage,
  onSend,
  pending,
  assist,
  vrl,
  draftSaved,
}: {
  message: string;
  setMessage: (v: string) => void;
  onSend: (msg: string) => void;
  pending: boolean;
  assist: ParserAssist;
  vrl: string;
  draftSaved: boolean;
}) {
  const STARTERS = [
    'Explain this parser',
    'Add geo enrichment',
    'Redact sensitive fields',
    'Find redundant logic',
  ];
  const repairing = assist.repair.status === 'running';
  const disabled = pending || !draftSaved || repairing;
  const suggestion = assist.suggestion?.response ?? null;
  const stale = Boolean(assist.suggestion && assist.suggestion.baseVrl !== vrl);
  const serverFailing =
    suggestion?.validation?.valid === false || (suggestion?.test_results ?? []).some((t) => !t.success);

  return (
    <div className="flex flex-col flex-1 min-h-0">
      <div className="px-4 py-3.5 space-y-3 flex-1 overflow-y-auto scrollbar-thin">
        {!draftSaved ? (
          <div className="rounded-md bg-warning/[0.08] border border-warning/30 p-3 flex items-start gap-2">
            <Info className="w-3.5 h-3.5 text-warning shrink-0 mt-0.5" strokeWidth={1.5} />
            <div className="text-[12px] text-foreground/85 leading-relaxed">
              <span className="text-foreground font-medium">Save a draft first</span> to edit it with pivt.
            </div>
          </div>
        ) : (
          <div className="rounded-md bg-primary/[0.08] border border-primary/20 p-3 flex items-start gap-2">
            <PivtIcon className="w-3.5 h-3.5 text-primary shrink-0 mt-0.5" />
            <div className="text-[12px] text-foreground/85 leading-relaxed">
              <span className="text-foreground font-medium">Ask pivt</span> to add fields, rename, redact, or explain.
            </div>
          </div>
        )}
        <RepairStatus assist={assist} draftSaved={draftSaved} pending={pending} />
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
          {STARTERS.map((q) => (
            <button
              key={q}
              type="button"
              disabled={disabled}
              onClick={() => onSend(q)}
              className="w-full text-left h-8 px-2.5 rounded-md border border-border bg-background text-[12px] text-foreground/85 hover:text-foreground hover:border-primary/40 disabled:opacity-50 disabled:cursor-not-allowed truncate"
            >
              {q}
            </button>
          ))}
        </div>
        {suggestion && (
          <div className="rounded-md border border-border bg-background p-3 space-y-2.5" data-testid="pivt-suggestion">
            <div className="text-[12px] text-muted-foreground leading-relaxed whitespace-pre-wrap break-words">
              {suggestion.message}
            </div>
            {suggestion.updated_vrl ? (
              <>
                {serverFailing && (
                  <div className="text-[11.5px] text-warning leading-relaxed" data-testid="pivt-suggestion-failing">
                    pivt&apos;s own check says this version still has problems. You can apply it and keep fixing, or ask
                    again.
                  </div>
                )}
                {stale && (
                  <div className="text-[11.5px] text-warning leading-relaxed" data-testid="pivt-suggestion-stale">
                    You changed the parser after asking. Applying this replaces those changes.
                  </div>
                )}
                <Button
                  type="button"
                  size="sm"
                  variant="default"
                  className="h-7 gap-1.5 text-[12px] w-full"
                  onClick={assist.applySuggestion}
                  disabled={repairing}
                >
                  <Check className="w-3.5 h-3.5" strokeWidth={1.5} />
                  {stale ? 'Apply anyway' : 'Apply to editor'}
                </Button>
              </>
            ) : (
              <div className="text-[11.5px] text-muted-foreground/85" data-testid="pivt-suggestion-no-code">
                pivt answered without changing the parser. The editor still has your current version.
              </div>
            )}
          </div>
        )}
        {assist.applyCheck && (
          <ApplyCheckResult check={assist.applyCheck} onRepair={assist.onRepair} canRepair={draftSaved && !repairing} />
        )}
      </div>
      <div className="shrink-0 p-3 border-t border-border">
        <div className="flex items-end gap-2">
          <textarea
            rows={2}
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            disabled={!draftSaved || repairing}
            placeholder={draftSaved ? 'Ask pivt to edit, explain, or add fields…' : 'Save draft to enable pivt chat…'}
            className="flex-1 resize-none px-2.5 py-2 rounded-md border border-border bg-background text-[12px] text-foreground placeholder:text-muted-foreground/60 focus:border-primary focus:outline-none disabled:opacity-50"
          />
          <Button
            type="button"
            variant="default"
            size="sm"
            className="h-9 px-3 gap-1"
            disabled={disabled || !message.trim()}
            onClick={() => onSend(message)}
          >
            {pending ? (
              <LoadingIcon variant="parse" className="w-3.5 h-3.5" />
            ) : (
              <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.5} />
            )}
          </Button>
        </div>
      </div>
    </div>
  );
}

function ApplyCheckResult({
  check,
  onRepair,
  canRepair,
}: {
  check: ApplyCheck;
  onRepair: () => void;
  canRepair: boolean;
}) {
  if (check.status === 'checking') {
    return (
      <div
        className="rounded-md border border-border bg-background p-3 text-[12px] text-muted-foreground"
        role="status"
        data-testid="pivt-apply-check"
      >
        Applied. Checking the parser…
      </div>
    );
  }
  if (check.passes) {
    return (
      <div
        className="rounded-md border border-success/30 bg-success/[0.06] p-3 text-[12px] text-foreground"
        role="status"
        data-testid="pivt-apply-check"
      >
        Applied. The VRL is valid
        {check.total > 0 ? (
          <>
            {' '}
            and <span className="font-mono tabular-nums">{check.passing}/{check.total}</span> samples pass.
          </>
        ) : (
          '. There are no samples to test it with.'
        )}
      </div>
    );
  }
  return (
    <div
      className="rounded-md border border-destructive/30 bg-destructive/[0.06] p-3 space-y-2"
      role="status"
      data-testid="pivt-apply-check"
    >
      <div className="text-[12px] text-foreground">Applied, but the parser still has problems:</div>
      <ProblemList problems={check.problems} />
      {canRepair && (
        <Button type="button" size="sm" variant="outline" className="h-7 gap-1.5 text-[12px] w-full" onClick={onRepair}>
          <PivtIcon className="w-3.5 h-3.5" />
          Fix with pivt
        </Button>
      )}
    </div>
  );
}

function ProblemList({ problems }: { problems: string[] }) {
  if (problems.length === 0) return null;
  return (
    <ul className="space-y-1" data-testid="repair-problems">
      {problems.map((p, i) => (
        <li key={i} className="text-[11.5px] font-mono text-destructive break-words leading-snug">
          {p}
        </li>
      ))}
    </ul>
  );
}

function RepairStatus({ assist, draftSaved, pending }: { assist: ParserAssist; draftSaved: boolean; pending: boolean }) {
  const { repair } = assist;
  if (repair.status === 'idle') {
    if (!assist.hasProblems || !draftSaved) return null;
    return (
      <div className="rounded-md border border-destructive/30 bg-destructive/[0.04] p-3 space-y-2" data-testid="repair-offer">
        <div className="text-[12px] text-foreground/85 leading-relaxed">
          The parser has errors or failing samples. pivt can try to fix them. It checks each fix and tries up to{' '}
          {MAX_REPAIR_ATTEMPTS} times.
        </div>
        <Button type="button" size="sm" variant="default" className="h-7 gap-1.5 text-[12px] w-full" onClick={assist.onRepair} disabled={pending}>
          <PivtIcon className="w-3.5 h-3.5" />
          Fix with pivt
        </Button>
      </div>
    );
  }
  if (repair.status === 'running') {
    return (
      <div className="rounded-md border border-primary/30 bg-primary/[0.06] p-3 space-y-2" role="status" data-testid="repair-running">
        <div className="flex items-center gap-2">
          <LoadingIcon variant="parse" className="w-3.5 h-3.5 text-primary" />
          <span className="text-[12px] text-foreground">
            Try <span className="font-mono tabular-nums">{repair.attempt}</span> of{' '}
            <span className="font-mono tabular-nums">{MAX_REPAIR_ATTEMPTS}</span>:{' '}
            {repair.phase === 'asking' ? 'pivt is writing a fix' : 'checking the parser'}
          </span>
        </div>
        <div className="text-[11.5px] text-muted-foreground">
          Each try can take a few minutes. The editor is locked until it ends.
        </div>
        <Button type="button" size="sm" variant="outline" className="h-7 text-[12px] w-full" onClick={assist.onCancelRepair}>
          Stop
        </Button>
      </div>
    );
  }
  const { result } = repair;
  const changed = result.attempts.some((a) => a.outcome === 'passed' || a.outcome === 'failed');
  const undo = changed && (
    <Button type="button" size="sm" variant="ghost" className="h-7 text-[12px] w-full" onClick={assist.onUndoRepair} data-testid="repair-undo">
      Undo pivt&apos;s changes
    </Button>
  );
  if (result.status === 'passed') {
    const total = result.check.tests.length;
    return (
      <div className="rounded-md border border-success/30 bg-success/[0.06] p-3 space-y-1.5" role="status" data-testid="repair-passed">
        <div className="text-[12px] text-foreground">
          {result.attempts.length === 0 ? 'The parser already passes.' : 'Fixed.'} The VRL is valid
          {total > 0 ? (
            <>
              {' '}
              and <span className="font-mono tabular-nums">{total}/{total}</span> samples pass.
            </>
          ) : (
            '. There are no samples to test it with.'
          )}
        </div>
        {undo}
      </div>
    );
  }
  if (result.status === 'cancelled') {
    return (
      <div className="rounded-md border border-border bg-background p-3 space-y-1.5" role="status" data-testid="repair-cancelled">
        <div className="text-[12px] text-foreground">
          Stopped. The editor has the latest version pivt wrote, if any.
        </div>
        <Button type="button" size="sm" variant="ghost" className="h-7 text-[12px] w-full" onClick={assist.onUndoRepair} data-testid="repair-undo">
          Go back to the parser from before
        </Button>
      </div>
    );
  }
  const problems = parserCheckProblems(result.check);
  const tries = result.attempts.length;
  return (
    <div className="rounded-md border border-destructive/30 bg-destructive/[0.06] p-3 space-y-2.5" role="alert" data-testid="repair-failed">
      <div className="text-[12.5px] font-medium text-foreground">pivt could not fix this parser</div>
      <div className="text-[12px] text-foreground/85 leading-relaxed">
        {result.aiError ? (
          <>
            The pivt request failed: <span className="font-mono">{result.aiError}</span>
          </>
        ) : changed ? (
          <>
            It tried {tries} {tries === 1 ? 'time' : 'times'}. The editor has its latest try, and it still fails the
            checks.
          </>
        ) : (
          <>pivt did not send back a changed parser. The editor still has your version.</>
        )}
      </div>
      {problems.length > 0 && (
        <div className="space-y-1">
          <SectionLabel as="div">First problems</SectionLabel>
          <ProblemList problems={problems} />
        </div>
      )}
      <div className="text-[11.5px] text-foreground/80 leading-relaxed" data-testid="repair-model-hint">
        A stronger model usually fixes this. Parser repair works best on the strongest model you have, such as an
        Opus-class model.
        {result.model && (
          <>
            {' '}
            Model in use: <span className="font-mono text-foreground" data-testid="repair-model">{result.model}</span>.
          </>
        )}{' '}
        {assist.canOpenAiSettings ? (
          <Link to="/settings/ai?tab=agents" className="text-primary hover:underline" data-testid="repair-ai-settings">
            Change it in AI &amp; pivt settings
          </Link>
        ) : (
          <>Ask an admin to pick a stronger model in AI &amp; pivt settings.</>
        )}
      </div>
      <div className="flex flex-col gap-1.5">
        <Button type="button" size="sm" variant="default" className="h-7 gap-1.5 text-[12px] w-full" onClick={assist.onEditYourself} data-testid="repair-edit-yourself">
          <Code className="w-3.5 h-3.5" strokeWidth={1.5} />
          Edit the VRL yourself
        </Button>
        <Button type="button" size="sm" variant="outline" className="h-7 gap-1.5 text-[12px] w-full" onClick={assist.onRepair}>
          <PivtIcon className="w-3.5 h-3.5" />
          Try again
        </Button>
        {undo}
      </div>
    </div>
  );
}
