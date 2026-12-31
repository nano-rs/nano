// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * ParserTestLab — Redesigned right-side panel for testing and diagnosing VRL parsers (NAN-6202).
 *
 * - Honest rule-match classification (`API Activity` / `Base Event, no rule` / `Parse error` / `OCSF error`)
 * - Source switcher: `Latest events` | `Latest that matched no rule` (`unmatched_only: true`) | `Paste raw logs`
 * - Draft before/after comparison (`new`, `was <prev>`, `removed`, `Show only changes`)
 * - Clickable `line N` pills & Diagnostics jump actions (`Show line N`, `Show the event`)
 * - Global `Ask pivt` trigger via `openPivtPanel(...)` (no embedded pivt window)
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown, Database, Hammer, Play } from 'lucide-react';
import { VrlErrorText } from './VrlErrorText';
import { extractFields } from './TestResultRow';
import { parseSampleLines } from './forge-utils';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { OcsfValidationErrors } from '@/components/log-sources/OcsfGate';
import { Term } from '@/components/ui/term';
import { useTestLogSourceVrl, useTestLogSourceVrlLive } from '@/hooks/use-api';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilitiesOptional } from '@/hooks/use-capabilities';
import { useIsOcsfOptional } from '@/hooks/useSchemaFieldMap';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import { fetchForgeLiveSamples } from '@/lib/api/parsers-forge';
import {
  FORGE_LIVE_SAMPLES_LIMIT,
  MAX_ETCH_SAMPLE_BYTES,
  MAX_ETCH_TOTAL_BYTES,
  boundEtchSamples,
  extractSynthesizedVrl,
  fetchUnmatchedOrLatestSamples,
  formatEtchSampleProgress,
  formatSamplesForTextarea,
  isAbortError,
  mergeEtchSampleBatches,
} from '@/lib/fetch-source-samples';
import { runParserTests } from '@/lib/parser-test-pool';
import { openPivtPanel } from '@/enterprise/components/pivt/commands/router';
import { cn } from '@/lib/utils';
import type {
  LiveTestResult,
  LogSourceTestResult,
  LogSourceVrlValidationResult,
} from '@/lib/api/types';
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
} from '@/lib/parser-test-classification';

export type ParserTestLabTab = 'events' | 'diag';
export type ParserTestSourceMode = 'latest' | 'unmatched' | 'paste';

export interface ParserTestLabContextSummary {
  sourceMode: ParserTestSourceMode;
  total: number;
  matched: number;
  fallback: number;
  errored: number;
  hasComparison: boolean;
  previousMatched: number;
  summaryText: string;
  unmatchedSamples: string[];
  recentSamples: string[];
  ocsfErrors: string[];
}

export interface EtchDraftMeta {
  samplesUsed: number;
  shapesUsed?: number;
  provider: string;
  parserName: string;
  className: string | null;
  verificationPassed: boolean;
}

export interface ParserTestLabProps {
  vrlCode: string;
  sourceType: string;
  /** Optional additional canonical `metadata.log_source` aliases for multi-alias sources. */
  sourceSlugs?: string[];
  /** Search field used when auto-fetching raw samples for Etch (defaults to `'metadata.log_source'`). */
  searchField?: string;
  sourceName?: string;
  currentDeployedVrl?: string;
  /**
   * Live deployed parser VRL baseline even while viewing read-only, so
   * in-editor `Draft with etch` can immediately compare the synthesized draft
   * against the deployed baseline (`NAN-6204`).
   */
  deployedBaselineVrl?: string;
  /**
   * NAN-874: when present, the paste test runs `vrlCode → extensionVrl` as a chain
   * (matches the production extension pipeline). Live modes are disabled in this mode
   * and paste mode is selected automatically.
   */
  extensionVrl?: string;
  /**
   * NAN-5079: the source under test. A passing OCSF test of its STORED parser
   * generation becomes the source's OCSF receipt (the server ignores an
   * unsaved buffer).
   */
  logSourceId?: string;
  /** Latest syntax validation verdict from the VRL pane's Validate button. */
  validationResult?: LogSourceVrlValidationResult | null;
  /** Optional controlled right-pane tab (`events` | `diag`). */
  activeTab?: ParserTestLabTab;
  onActiveTabChange?: (tab: ParserTestLabTab) => void;
  /** Currently highlighted 1-based line in the left VRL pane. */
  highlightedLine?: number | null;
  /** Jump & highlight a 1-based line number in the left VRL pane (pass null to clear). */
  onHighlightLine?: (line: number | null) => void;
  /** When true (editing / draft diff), hides `line N` pills on compared rows to avoid stale line numbers. */
  isDraftMode?: boolean;
  /** Bumped by the host page on Discard draft / Publish to clear cached draft comparison results. */
  resultsRevision?: number;
  /** Notifies the host page whenever tested results change so `usePivtPage` stays current. */
  onTestSummaryChange?: (summary: ParserTestLabContextSummary | null) => void;
  /**
   * Called when in-editor `Draft with etch` / `Fix with etch` synthesizes a
   * draft OCSF parser (`promote: false`). Host enters edit/Changes diff view
   * without auto-saving or auto-publishing (`NAN-6204`).
   */
  onApplyEtchDraft?: (vrl: string, meta: EtchDraftMeta) => void;
}

interface NormalizedTestEvent {
  input: string;
  newParse: LogSourceTestResult;
  currentParse?: LogSourceTestResult;
  newFields: Record<string, string>;
  currentFields?: Record<string, string>;
  classification: EventClassification;
  previousClassification?: EventClassification;
  title: string;
}

const MAX_PASTE_EVENTS = 20;

function isParserPivtAvailable(
  caps: ReturnType<typeof useCapabilitiesOptional>,
  hasMelodParserPermission: boolean,
): boolean {
  return (
    caps !== null &&
    !caps.fallback &&
    caps.edition === 'enterprise' &&
    caps.capabilities.melod === true &&
    hasMelodParserPermission
  );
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

function normalizeLiveResult(
  result: LiveTestResult,
  index: number,
  isOcsf: boolean,
): NormalizedTestEvent {
  const newFields = extractFields(result.new_parse.output);
  const currentFields = result.current_parse ? extractFields(result.current_parse.output) : undefined;
  const classification = classifyParserTestResult(result.new_parse, { isOcsf });
  const previousClassification = result.current_parse
    ? classifyParserTestResult(result.current_parse, { isOcsf })
    : undefined;
  const title = deriveEventTitle(newFields, result.input, index);
  return {
    input: result.input,
    newParse: result.new_parse,
    currentParse: result.current_parse,
    newFields,
    currentFields,
    classification,
    previousClassification,
    title,
  };
}

function normalizePasteResult(
  sampleInput: string,
  result: LogSourceTestResult,
  index: number,
  isOcsf: boolean,
): NormalizedTestEvent {
  const newFields = extractFields(result.output);
  const classification = classifyParserTestResult(result, { isOcsf });
  const title = deriveEventTitle(newFields, sampleInput, index);
  return {
    input: sampleInput,
    newParse: result,
    newFields,
    classification,
    title,
  };
}

function initialExpandedIndices(count: number): Set<number> {
  const open = new Set<number>();
  for (let i = 0; i < Math.min(count, 2); i++) open.add(i);
  return open;
}

function ParserEventRow({
  event,
  index,
  expanded,
  onToggle,
  onlyChanges,
  showLineLinks,
  lineIndex,
  highlightedLine,
  onHighlightLine,
}: {
  event: NormalizedTestEvent;
  index: number;
  expanded: boolean;
  onToggle: () => void;
  onlyChanges: boolean;
  showLineLinks: boolean;
  lineIndex: ReturnType<typeof buildVrlFieldLineIndex>;
  highlightedLine?: number | null;
  onHighlightLine?: (line: number | null) => void;
}) {
  const { rows, totalCount, changedCount } = useMemo(
    () =>
      buildEventFieldRows({
        newFields: event.newFields,
        currentFields: event.currentFields,
        classification: event.classification,
        lineIndex,
        showLineLinks,
        onlyChanges,
      }),
    [event.newFields, event.currentFields, event.classification, lineIndex, showLineLinks, onlyChanges],
  );

  const hasComparison = event.currentFields !== undefined;
  const countLabel =
    hasComparison && onlyChanges
      ? `${changedCount} changed`
      : `${totalCount} ${totalCount === 1 ? 'field' : 'fields'}`;

  return (
    <article
      className="border-t border-border first:border-t-border"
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
        <span className="shrink-0 text-[12px] tabular-nums text-muted-foreground">
          {countLabel}
        </span>
      </button>

      {expanded && (
        <div className="px-4 pb-3.5 pt-1">
          <p className="mb-2.5 rounded-md border border-border/60 bg-background px-3 py-2 font-mono text-[12px] leading-[1.55] text-muted-foreground [overflow-wrap:anywhere]">
            {event.input}
          </p>

          {event.newParse.schema_validation && !event.newParse.schema_validation.valid && (
            <div className="mb-2 rounded-md border border-destructive/30 bg-destructive/5">
              <OcsfValidationErrors validation={event.newParse.schema_validation} />
            </div>
          )}

          {event.newParse.error &&
            (!event.newParse.schema_validation || event.newParse.schema_validation.valid) && (
              <div className="mb-2">
                <VrlErrorText error={event.newParse.error} />
              </div>
            )}

          {rows.length === 0 ? (
            <p className="py-1 text-[12px] text-muted-foreground">
              {hasComparison && onlyChanges
                ? 'No fields changed for this event.'
                : 'No fields extracted.'}
            </p>
          ) : (
            <div className="space-y-0.5">
              {rows.map((row) => {
                const isHighlighted =
                  row.lineNumber !== null && highlightedLine === row.lineNumber;
                const isShortBadgeNote =
                  row.changeNote === 'new' || row.changeNote === 'removed';
                const isStackedChangeNote = Boolean(row.changeNote) && !isShortBadgeNote;
                return (
                  <div
                    key={row.key}
                    className="flex items-baseline gap-3 font-mono text-[12px] leading-[22px]"
                  >
                    <span className="w-[188px] shrink-0 text-muted-foreground [overflow-wrap:anywhere] sm:w-[210px]">
                      {row.key}
                    </span>
                    <div className="min-w-0 flex-1">
                      <span
                        className={cn(
                          'block [overflow-wrap:anywhere]',
                          fieldValueTextClass(row.tone),
                        )}
                      >
                        {row.value || <span className="text-muted-foreground/40">-</span>}
                      </span>
                      {isStackedChangeNote && (
                        <div className="text-[11.5px] leading-[18px] text-muted-foreground [overflow-wrap:anywhere]">
                          {row.changeNote}
                        </div>
                      )}
                    </div>
                    {isShortBadgeNote && (
                      <span className="shrink-0 text-right text-[11.5px] text-muted-foreground">
                        {row.changeNote}
                      </span>
                    )}
                    {row.lineNumber !== null && onHighlightLine && (
                      <button
                        type="button"
                        onClick={() =>
                          onHighlightLine(isHighlighted ? null : row.lineNumber)
                        }
                        aria-label={`Show line ${row.lineNumber}, which sets ${row.key}`}
                        className={cn(
                          'shrink-0 rounded px-1.5 text-[11.5px] leading-[20px] text-primary transition-colors hover:bg-primary/15',
                          isHighlighted && 'bg-primary/20 font-medium',
                        )}
                      >
                        line {row.lineNumber}
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </article>
  );
}

function DiagnosticsView({
  diagnostics,
  validationResult,
  testedCount,
  matchedCount,
  isOcsf,
  pivtAvailable,
  etchAvailable,
  etchRunning,
  onShowLine,
  onShowEvent,
  onAskPivtDraftRule,
  onDraftWithEtch,
}: {
  diagnostics: ParserDiagnosticItem[];
  validationResult?: LogSourceVrlValidationResult | null;
  testedCount: number;
  matchedCount: number;
  isOcsf: boolean;
  pivtAvailable: boolean;
  etchAvailable: boolean;
  etchRunning: boolean;
  onShowLine?: (line: number) => void;
  onShowEvent: (eventIndex: number) => void;
  onAskPivtDraftRule: () => void;
  onDraftWithEtch: () => void;
}) {
  if (diagnostics.length === 0) {
    const hasRunChecks = Boolean(validationResult) || testedCount > 0;
    if (!hasRunChecks) {
      return (
        <div className="p-5">
          <h3 className="text-[13.5px] font-semibold text-foreground">No diagnostics yet</h3>
          <p className="mt-1 text-[12.5px] leading-relaxed text-muted-foreground">
            Run <span className="font-medium text-foreground">Validate</span> or{' '}
            <span className="font-medium text-foreground">Fetch events</span> to inspect <Term id="vrl">VRL</Term> syntax
            {isOcsf ? ', OCSF compliance, and unmatched event shapes' : ' and parsed outputs'}.
          </p>
        </div>
      );
    }

    const detailParts: string[] = [];
    if (validationResult?.valid) detailParts.push('VRL syntax is valid');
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
      <div className="p-5" data-testid="parser-diagnostics-clean">
        <h3 className="text-[13.5px] font-semibold text-foreground">No problems found</h3>
        <p className="mt-1 text-[12.5px] leading-relaxed text-muted-foreground">
          {detailParts.join(', ')}.
        </p>
      </div>
    );
  }

  return (
    <div className="flex-1 min-h-0 overflow-y-auto p-5 space-y-5" data-testid="parser-diagnostics-list">
      {diagnostics.map((diag) => (
        <div key={diag.id} className="space-y-1.5 border-b border-border/60 pb-4 last:border-b-0 last:pb-0">
          <div className="flex items-baseline gap-2">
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
          </div>
          {diag.kind === 'vrl-syntax' ? (
            <pre className="whitespace-pre-wrap font-mono text-[12px] leading-relaxed text-muted-foreground [overflow-wrap:anywhere]">
              {diag.description}
            </pre>
          ) : (
            <p className="text-[12.5px] leading-relaxed text-muted-foreground">
              {diag.description}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-4 pt-0.5">
            {diag.line != null && onShowLine && (
              <button
                type="button"
                onClick={() => onShowLine(diag.line!)}
                className="text-[12.5px] font-medium text-primary hover:text-primary/80 transition-colors"
                data-testid={`diag-show-line-${diag.line}`}
              >
                Show line {diag.line}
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
            {diag.kind === 'fallback' && etchAvailable && (
              <button
                type="button"
                onClick={onDraftWithEtch}
                disabled={etchRunning}
                data-testid="diag-fix-with-etch-btn"
                className="inline-flex items-center gap-1 text-[12.5px] font-medium text-primary hover:text-primary/80 transition-colors disabled:opacity-50"
              >
                {etchRunning ? (
                  <>
                    <LoadingIcon variant="parse" className="h-3 w-3" />
                    Drafting…
                  </>
                ) : (
                  'Fix with etch'
                )}
              </button>
            )}
            {diag.kind === 'fallback' && pivtAvailable && (
              <button
                type="button"
                onClick={onAskPivtDraftRule}
                className="text-[12.5px] font-medium text-primary hover:text-primary/80 transition-colors"
              >
                Ask pivt to draft a rule
              </button>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}

export function ParserTestLab({
  vrlCode,
  sourceType,
  sourceSlugs,
  searchField = 'metadata.log_source',
  sourceName,
  currentDeployedVrl,
  deployedBaselineVrl,
  extensionVrl,
  logSourceId,
  validationResult = null,
  activeTab: controlledTab,
  onActiveTabChange,
  highlightedLine = null,
  onHighlightLine,
  isDraftMode = false,
  resultsRevision = 0,
  onTestSummaryChange,
  onApplyEtchDraft,
}: ParserTestLabProps) {
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const caps = useCapabilitiesOptional();
  const isOcsf = useIsOcsfOptional();
  const canSearch = hasPermission('search:execute');
  const canViewParsers = hasPermission('parsers:view');
  const hasExtension = extensionVrl !== undefined;
  const liveSupported = canSearch && !hasExtension;
  const pivtAvailable = isParserPivtAvailable(caps, hasPermission('melod:parser'));
  const etchAvailable =
    isOcsf &&
    !hasExtension &&
    Boolean(onApplyEtchDraft) &&
    hasPermission('parsers:create') &&
    hasPermission('log_sources:edit');

  const { mutate: testVrl, loading: testLoading } = useTestLogSourceVrl();
  const { mutate: testVrlLive, loading: liveLoading } = useTestLogSourceVrlLive();

  const [internalTab, setInternalTab] = useState<ParserTestLabTab>('events');
  const activeTab = controlledTab ?? internalTab;
  const setActiveTab = useCallback(
    (next: ParserTestLabTab) => {
      setInternalTab(next);
      onActiveTabChange?.(next);
    },
    [onActiveTabChange],
  );

  const [sourceMode, setSourceMode] = useState<ParserTestSourceMode>(() =>
    liveSupported ? 'latest' : 'paste',
  );
  const effectiveSourceMode: ParserTestSourceMode = !liveSupported
    ? 'paste'
    : !isOcsf && sourceMode === 'unmatched'
      ? 'latest'
      : sourceMode;

  const [liveLimit, setLiveLimit] = useState<'10' | '25' | '50'>('10');
  const [liveResultsByMode, setLiveResultsByMode] = useState<{
    latest: LiveTestResult[] | null;
    unmatched: LiveTestResult[] | null;
  }>({ latest: null, unmatched: null });

  const [pasteInput, setPasteInput] = useState('');
  const [pasteResults, setPasteResults] = useState<
    Array<{ input: string; result: LogSourceTestResult }> | null
  >(null);
  const [autoNormalize, setAutoNormalize] = useState(false);

  const [expandedRowsByMode, setExpandedRowsByMode] = useState<
    Record<ParserTestSourceMode, Set<number>>
  >(() => ({
    latest: new Set(),
    unmatched: new Set(),
    paste: new Set(),
  }));
  const [onlyChanges, setOnlyChanges] = useState(false);

  // In-editor Etch synthesis state (`NAN-6204`)
  const [etchRunning, setEtchRunning] = useState(false);
  const [etchProgress, setEtchProgress] = useState<string | null>(null);
  const [etchStartedAt, setEtchStartedAt] = useState<number | null>(null);
  const [etchElapsedSec, setEtchElapsedSec] = useState(0);

  const eventListRef = useRef<HTMLDivElement>(null);
  const liveReqSeqRef = useRef(0);
  const pasteReqSeqRef = useRef(0);
  const etchReqSeqRef = useRef(0);
  const etchAbortRef = useRef<AbortController | null>(null);
  const etchAutoRetestSeqRef = useRef<number | null>(null);
  const prevIsDraftRef = useRef(isDraftMode);
  const effectiveSourceModeRef = useRef(effectiveSourceMode);
  effectiveSourceModeRef.current = effectiveSourceMode;
  const liveLimitRef = useRef(liveLimit);
  liveLimitRef.current = liveLimit;
  const pasteInputRef = useRef(pasteInput);
  pasteInputRef.current = pasteInput;
  const autoNormalizeRef = useRef(autoNormalize);
  autoNormalizeRef.current = autoNormalize;

  // Invalidate all in-flight test/Etch requests and abort Etch synthesis on unmount.
  useEffect(() => {
    return () => {
      liveReqSeqRef.current += 1;
      pasteReqSeqRef.current += 1;
      etchReqSeqRef.current += 1;
      etchAutoRetestSeqRef.current = null;
      etchAbortRef.current?.abort();
      etchAbortRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (etchStartedAt === null) {
      setEtchElapsedSec(0);
      return;
    }
    setEtchElapsedSec(Math.floor((Date.now() - etchStartedAt) / 1000));
    const timer = window.setInterval(() => {
      setEtchElapsedSec(Math.floor((Date.now() - etchStartedAt) / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [etchStartedAt]);

  // Drop in-flight requests and clear stale results when switching to another log source.
  useEffect(() => {
    liveReqSeqRef.current += 1;
    pasteReqSeqRef.current += 1;
    etchReqSeqRef.current += 1;
    etchAutoRetestSeqRef.current = null;
    etchAbortRef.current?.abort();
    etchAbortRef.current = null;
    setEtchRunning(false);
    setEtchProgress(null);
    setEtchStartedAt(null);
    setLiveResultsByMode({ latest: null, unmatched: null });
    setPasteResults(null);
    setExpandedRowsByMode({
      latest: new Set(),
      unmatched: new Set(),
      paste: new Set(),
    });
    setOnlyChanges(false);
  }, [logSourceId, sourceType]);

  // Clear cached live & paste test results and abort in-flight Etch synthesis
  // after Discard draft, Publish, or route :id changes (P2-2 / NAN-6204).
  useEffect(() => {
    if (resultsRevision === 0) return;
    liveReqSeqRef.current += 1;
    pasteReqSeqRef.current += 1;
    etchReqSeqRef.current += 1;
    etchAutoRetestSeqRef.current = null;
    etchAbortRef.current?.abort();
    etchAbortRef.current = null;
    setEtchRunning(false);
    setEtchProgress(null);
    setEtchStartedAt(null);
    setLiveResultsByMode({ latest: null, unmatched: null });
    setPasteResults(null);
    setExpandedRowsByMode({
      latest: new Set(),
      unmatched: new Set(),
      paste: new Set(),
    });
    setOnlyChanges(false);
  }, [resultsRevision]);

  useEffect(() => {
    const wasDraft = prevIsDraftRef.current;
    prevIsDraftRef.current = isDraftMode;
    if (wasDraft && !isDraftMode) {
      if (
        etchAutoRetestSeqRef.current !== null &&
        etchAutoRetestSeqRef.current === liveReqSeqRef.current
      ) {
        etchAutoRetestSeqRef.current = null;
        return;
      }
      etchAutoRetestSeqRef.current = null;
      liveReqSeqRef.current += 1;
      setLiveResultsByMode({ latest: null, unmatched: null });
      setExpandedRowsByMode((prev) => ({
        ...prev,
        latest: new Set(),
        unmatched: new Set(),
      }));
      setOnlyChanges(false);
    }
  }, [isDraftMode]);

  // P1-4: in ExtensionTab, line links and static diagnostics must analyze `extensionVrl`
  // (the editor shown beside the panel), NOT the base parser `vrlCode`.
  const analyzedVrl = hasExtension ? extensionVrl : vrlCode;
  const lineIndex = useMemo(() => buildVrlFieldLineIndex(analyzedVrl), [analyzedVrl]);

  const activeEvents = useMemo<NormalizedTestEvent[]>(() => {
    if (effectiveSourceMode === 'paste') {
      return (pasteResults ?? []).map((item, idx) =>
        normalizePasteResult(item.input, item.result, idx, isOcsf),
      );
    }
    const raw = liveResultsByMode[effectiveSourceMode];
    return (raw ?? []).map((item, idx) => normalizeLiveResult(item, idx, isOcsf));
  }, [effectiveSourceMode, liveResultsByMode, pasteResults, isOcsf]);

  const summary = useMemo(
    () =>
      summarizeParserResults(
        activeEvents.map((ev) => ({
          newParse: ev.classification,
          currentParse: ev.previousClassification,
        })),
      ),
    [activeEvents],
  );

  // Reset `onlyChanges` if switching to a non-comparison dataset.
  useEffect(() => {
    if (!summary.hasComparison && onlyChanges) {
      setOnlyChanges(false);
    }
  }, [summary.hasComparison, onlyChanges]);

  // Publish compact live parser test summary up to the parent page for `usePivtPage`.
  useEffect(() => {
    if (!onTestSummaryChange) return;
    if (activeEvents.length === 0) {
      onTestSummaryChange(null);
      return;
    }
    const unmatchedSamples = activeEvents
      .filter((e) => e.classification.outcome === 'fallback')
      .slice(0, 3)
      .map((e) => e.input.slice(0, 300));
    const recentSamples = activeEvents
      .slice(0, 3)
      .map((e) => e.input.slice(0, 300));
    const ocsfErrors = activeEvents
      .flatMap((e) => e.newParse.schema_validation?.errors ?? [])
      .slice(0, 3)
      .map((err) => `${err.attribute_path || '(event)'}: ${err.message}`);

    onTestSummaryChange({
      sourceMode: effectiveSourceMode,
      total: summary.total,
      matched: summary.matched,
      fallback: summary.fallback,
      errored: summary.errored,
      hasComparison: summary.hasComparison,
      previousMatched: summary.previousMatched,
      summaryText: summary.text,
      unmatchedSamples,
      recentSamples,
      ocsfErrors,
    });
  }, [activeEvents, effectiveSourceMode, onTestSummaryChange, summary]);

  const diagnostics = useMemo<ParserDiagnosticItem[]>(() => {
    const diagEvents: DiagnosticEventInput[] = activeEvents.map((ev) => ({
      input: ev.input,
      parse: ev.newParse,
      classification: ev.classification,
      fields: ev.newFields,
    }));
    return computeParserDiagnostics({
      vrlCode: analyzedVrl,
      validationResult,
      events: diagEvents,
      isExtension: hasExtension,
    });
  }, [analyzedVrl, validationResult, activeEvents, hasExtension]);

  const errorDiagCount = diagnostics.filter((d) => d.severity === 'error').length;
  const problemDiagCount = diagnostics.filter(
    (d) => d.severity === 'error' || d.severity === 'warning',
  ).length;

  const runLiveTest = async (opts?: {
    overrideVrl?: string;
    overrideCurrentVrl?: string;
    overrideMode?: 'latest' | 'unmatched';
    silentToast?: boolean;
  }) => {
    if (!canSearch) {
      if (!opts?.silentToast) {
        toast({
          title: 'Permission required',
          description: 'You need search:execute to fetch live ingested events.',
          variant: 'destructive',
        });
      }
      return;
    }
    const modeNow = opts?.overrideMode ?? effectiveSourceModeRef.current;
    const targetMode: 'latest' | 'unmatched' = modeNow === 'unmatched' ? 'unmatched' : 'latest';
    const unmatchedOnly = targetMode === 'unmatched';
    const reqId = ++liveReqSeqRef.current;

    try {
      const results = await testVrlLive({
        vrlCode: opts?.overrideVrl ?? vrlCode,
        sourceType,
        currentVrl:
          opts && 'overrideCurrentVrl' in opts ? opts.overrideCurrentVrl : currentDeployedVrl,
        limit: parseInt(liveLimitRef.current, 10),
        unmatchedOnly,
      });
      if (liveReqSeqRef.current !== reqId) return;
      setLiveResultsByMode((prev) => ({ ...prev, [targetMode]: results }));
      setExpandedRowsByMode((prev) => ({
        ...prev,
        [targetMode]: initialExpandedIndices(results.length),
      }));

      if (opts?.silentToast) return;

      if (results.length === 0) {
        toast({
          title: unmatchedOnly ? 'No unmatched events found' : 'No events found',
          description: unmatchedOnly
            ? 'All recent events matched a rule in the last 24 hours.'
            : 'No recent events were returned in the last 24 hours.',
        });
        return;
      }

      const normalized = results.map((r, i) => normalizeLiveResult(r, i, isOcsf));
      const nextSummary = summarizeParserResults(
        normalized.map((ev) => ({
          newParse: ev.classification,
          currentParse: ev.previousClassification,
        })),
      );

      if (nextSummary.errored > 0) {
        toast({
          title: `${nextSummary.errored} of ${nextSummary.total} failed`,
          description: nextSummary.text,
          variant: 'destructive',
        });
      } else if (nextSummary.hasComparison) {
        toast({
          title: 'Comparison updated',
          description: nextSummary.text,
        });
      } else if (nextSummary.matched === nextSummary.total && nextSummary.total > 0) {
        toast({
          title: isOcsf ? 'All events matched a rule' : 'All events parsed',
          description: nextSummary.text,
        });
      } else if (nextSummary.matched === 0 && nextSummary.total > 0) {
        toast({
          title: 'No events matched a rule',
          description: `${nextSummary.total} ${nextSummary.total === 1 ? 'event' : 'events'} fell back without a rule match.`,
        });
      } else {
        toast({
          title: nextSummary.text,
          description:
            nextSummary.fallback > 0
              ? `${nextSummary.fallback} fell back without a rule match.`
              : undefined,
        });
      }
    } catch (err) {
      if (liveReqSeqRef.current !== reqId) return;
      if (!opts?.silentToast) {
        toast({
          title: 'Live test error',
          description: err instanceof Error ? err.message : 'Failed to fetch events',
          variant: 'destructive',
        });
      }
    }
  };

  const handleFetchLive = () => runLiveTest();

  const runPasteTest = async (opts?: { overrideVrl?: string; silentToast?: boolean }) => {
    const lines = parseSampleLines(pasteInputRef.current);
    if (lines.length === 0) {
      if (!opts?.silentToast) {
        toast({
          title: 'No input',
          description: 'Paste one or more raw events to test',
          variant: 'destructive',
        });
      }
      return;
    }
    const capped = lines.slice(0, MAX_PASTE_EVENTS);
    if (lines.length > MAX_PASTE_EVENTS && !opts?.silentToast) {
      toast({
        title: `Capped at ${MAX_PASTE_EVENTS} events`,
        description: `Testing the first ${MAX_PASTE_EVENTS} of ${lines.length} events.`,
      });
    }
    const reqId = ++pasteReqSeqRef.current;
    try {
      const results = await runParserTests(capped, async (line) => {
        const r = await testVrl({
          vrlCode: opts?.overrideVrl ?? vrlCode,
          sampleLog: line,
          extensionVrl,
          logSourceId,
          ocsfAutoNormalize: isOcsf ? autoNormalizeRef.current : false,
        });
        return { input: line, result: r };
      });
      if (pasteReqSeqRef.current !== reqId) return;
      setPasteResults(results);
      setExpandedRowsByMode((prev) => ({
        ...prev,
        paste: initialExpandedIndices(results.length),
      }));
    } catch (err) {
      if (pasteReqSeqRef.current !== reqId) return;
      if (!opts?.silentToast) {
        toast({
          title: 'Test error',
          description: err instanceof Error ? err.message : 'Failed to test',
          variant: 'destructive',
        });
      }
    }
  };

  const handlePasteTest = () => runPasteTest();

  const handleCancelEtch = () => {
    etchReqSeqRef.current += 1;
    etchAbortRef.current?.abort();
    etchAbortRef.current = null;
    setEtchRunning(false);
    setEtchProgress(null);
    setEtchStartedAt(null);
  };

  const collectLoadedSamplesForEtch = (): {
    origin: 'paste' | 'live' | 'none';
    problems: string[];
    matched: string[];
  } => {
    const collectFromLive = (rows: LiveTestResult[]): { problems: string[]; matched: string[] } => {
      const problems: string[] = [];
      const matched: string[] = [];
      for (const r of rows) {
        const cls = classifyParserTestResult(r.new_parse, { isOcsf });
        if (cls.outcome === 'matched') matched.push(r.input);
        else problems.push(r.input);
      }
      return { problems, matched };
    };

    const collectFromPaste = (): { problems: string[]; matched: string[] } => {
      const pasted = parseSampleLines(pasteInputRef.current);
      if (pasted.length === 0) return { problems: [], matched: [] };
      if (!pasteResults || pasteResults.length === 0) {
        return { problems: pasted, matched: [] };
      }
      const outcomeByInput = new Map<string, EventClassification['outcome']>();
      for (const item of pasteResults) {
        outcomeByInput.set(
          item.input.trim(),
          classifyParserTestResult(item.result, { isOcsf }).outcome,
        );
      }
      const problems: string[] = [];
      const matched: string[] = [];
      for (const sample of pasted) {
        const outcome = outcomeByInput.get(sample.trim());
        if (outcome === 'matched') matched.push(sample);
        else problems.push(sample);
      }
      return { problems, matched };
    };

    // 1. Paste mode with non-empty raw paste text: honor the user's custom pasted logs
    //    without pulling unrelated live logs into a paste-only test.
    if (effectiveSourceMode === 'paste') {
      const pasted = collectFromPaste();
      if (pasted.problems.length > 0 || pasted.matched.length > 0) {
        return { origin: 'paste', ...pasted };
      }
      return { origin: 'none', problems: [], matched: [] };
    }

    // 2. Loaded live events: keep ALL loaded unmatched/errored and matched samples
    //    so we can union them with the full stratified live catalog (`NAN-6237`).
    const primaryLive =
      effectiveSourceMode === 'unmatched'
        ? liveResultsByMode.unmatched
        : liveResultsByMode.latest;
    const secondaryLive =
      effectiveSourceMode === 'unmatched'
        ? liveResultsByMode.latest
        : liveResultsByMode.unmatched;

    if ((primaryLive && primaryLive.length > 0) || (secondaryLive && secondaryLive.length > 0)) {
      const primary = primaryLive ? collectFromLive(primaryLive) : { problems: [], matched: [] };
      const secondary = secondaryLive
        ? collectFromLive(secondaryLive)
        : { problems: [], matched: [] };
      return {
        origin: 'live',
        problems: [...primary.problems, ...secondary.problems],
        matched: [...primary.matched, ...secondary.matched],
      };
    }

    // 3. Fallback to any paste results/input even if currently viewing a live mode,
    //    still allowing stratified live shapes to union in below.
    const pastedFallback = collectFromPaste();
    if (pastedFallback.problems.length > 0 || pastedFallback.matched.length > 0) {
      return { origin: 'live', ...pastedFallback };
    }

    return { origin: 'none', problems: [], matched: [] };
  };

  const handleDraftWithEtch = async () => {
    if (etchAbortRef.current !== null || etchRunning || !etchAvailable || !onApplyEtchDraft) return;
    const ctrl = new AbortController();
    etchAbortRef.current = ctrl;
    const reqId = ++etchReqSeqRef.current;

    setEtchRunning(true);
    setEtchStartedAt(Date.now());
    setEtchProgress('Collecting raw log samples…');

    try {
      const loaded = collectLoadedSamplesForEtch();
      const normalizedSourceType = sourceType.trim();
      const normalizedLogSourceId = logSourceId?.trim() || undefined;
      let samples: string[] = [];
      let autoFetchedSamples = false;
      let distinctShapesCount = 0;

      if (loaded.origin === 'paste') {
        samples = mergeEtchSampleBatches({
          problemSamples: loaded.problems,
          matchedSamples: loaded.matched,
          stratifiedSamples: [],
          maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
          maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
          maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
        });
        if (samples.length === 0) {
          toast({
            title: 'Sample too large',
            description: 'Each pasted raw log sample must be 128 KiB or smaller for etch synthesis.',
            variant: 'destructive',
          });
          return;
        }
      } else {
        // Live mode (whether 0, 10, 25, or 50 Test Lab rows are loaded) OR empty paste mode:
        // ALWAYS fetch stratified live shapes across all observed event shapes and union them
        // with the loaded Test Lab samples (keeping visible problem events FIRST; NAN-6237).
        let stratifiedSamples: string[] = [];
        if (
          isOcsf &&
          canViewParsers &&
          typeof api.parsersForge?.samples === 'function' &&
          (normalizedSourceType.length > 0 || normalizedLogSourceId !== undefined)
        ) {
          setEtchProgress('Loading live event shapes…');
          try {
            const liveShapes = await fetchForgeLiveSamples(
              {
                source_type: normalizedSourceType,
                log_source_id: normalizedLogSourceId ?? null,
                mode: 'all',
                limit: FORGE_LIVE_SAMPLES_LIMIT,
              },
              { signal: ctrl.signal },
            );
            if (etchReqSeqRef.current !== reqId || ctrl.signal.aborted) return;
            if (liveShapes && Array.isArray(liveShapes.samples) && liveShapes.samples.length > 0) {
              stratifiedSamples = liveShapes.samples;
              distinctShapesCount = Math.max(
                liveShapes.total_shapes_seen || 0,
                liveShapes.shapes?.length || 0,
              );
              if (loaded.origin === 'none') {
                autoFetchedSamples = true;
              }
            }
          } catch (err) {
            if (etchReqSeqRef.current !== reqId || ctrl.signal.aborted || isAbortError(err)) return;
            // Fall through gracefully with loaded Test Lab samples or raw search fallback below.
          }
        }

        samples = mergeEtchSampleBatches({
          problemSamples: loaded.problems,
          matchedSamples: loaded.matched,
          stratifiedSamples,
          maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
          maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
          maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
        });

        if (samples.length === 0) {
          distinctShapesCount = 0;
          if (!canSearch) {
            toast({
              title: 'Sample logs needed',
              description: 'Paste one or more raw log lines first, then click Draft with etch.',
            });
            return;
          }
          setEtchProgress('Fetching recent raw events…');
          const fetched = await fetchUnmatchedOrLatestSamples({
            sourceType,
            sourceTypes: sourceSlugs,
            searchField,
            isOcsf,
            limit: 12,
            hours: 24,
            signal: ctrl.signal,
          });
          if (etchReqSeqRef.current !== reqId || ctrl.signal.aborted) return;
          samples = boundEtchSamples(fetched.samples, {
            maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
            maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
            maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
          });
          autoFetchedSamples = true;
        }
      }

      if (samples.length === 0) {
        toast({
          title: 'No raw log samples found',
          description:
            'No recent raw events were returned in the last 24 hours. Fetch events or paste raw logs first.',
        });
        return;
      }

      setEtchProgress(formatEtchSampleProgress(samples.length, distinctShapesCount));
      const res = await api.parsersForge.synth(
        {
          samples,
          source_hint: sourceType,
          ...(normalizedLogSourceId ? { log_source_id: normalizedLogSourceId } : {}),
          promote: false,
        },
        {
          signal: ctrl.signal,
          onProgress: (p) => {
            if (etchReqSeqRef.current === reqId && p.message) {
              setEtchProgress(p.message);
            }
          },
        },
      );
      if (etchReqSeqRef.current !== reqId || ctrl.signal.aborted) return;

      const synthesizedVrl = extractSynthesizedVrl(res);
      if (!synthesizedVrl) {
        toast({
          title: 'Etch could not draft a parser',
          description:
            res.rejection_reason ||
            'No VRL output was returned. Try providing more representative raw log samples.',
          variant: 'destructive',
        });
        return;
      }

      const compareBaseline = currentDeployedVrl ?? deployedBaselineVrl ?? vrlCode;
      const matchesBaseline = synthesizedVrl === compareBaseline;
      const primaryBranchClass = res.ir?.router?.branches?.[0]?.class_name ?? null;
      onApplyEtchDraft(synthesizedVrl, {
        samplesUsed: samples.length,
        ...(distinctShapesCount > 0 ? { shapesUsed: distinctShapesCount } : {}),
        provider: res.backend_used,
        parserName: res.parser_name,
        className: primaryBranchClass,
        verificationPassed: res.verification?.passed ?? true,
      });

      const coveragePrefix =
        distinctShapesCount > 0
          ? `Synthesized across ${samples.length} ${samples.length === 1 ? 'sample' : 'samples'} (${distinctShapesCount} ${distinctShapesCount === 1 ? 'event shape' : 'event shapes'}). `
          : '';

      toast({
        title: matchesBaseline
          ? 'Etch draft matches the live parser'
          : 'Etch drafted a parser update',
        description: matchesBaseline
          ? `${coveragePrefix}The synthesized VRL is identical to the deployed parser — inspect results or add more diverse samples.`
          : res.verification && !res.verification.passed
            ? `${coveragePrefix}Review the diff and Diagnostics before deploying — some checks reported warnings or errors.`
            : `${coveragePrefix}Review the diff and click Review and deploy when ready.`,
      });

      // Switch to Parsed events and immediately re-compare the new draft against the deployed baseline.
      setActiveTab('events');
      if (effectiveSourceModeRef.current === 'paste') {
        if (autoFetchedSamples && pasteInputRef.current.trim().length === 0 && samples.length > 0) {
          const formatted = formatSamplesForTextarea(samples);
          pasteInputRef.current = formatted;
          setPasteInput(formatted);
        }
        if (pasteInputRef.current.trim().length > 0) {
          void runPasteTest({ overrideVrl: synthesizedVrl, silentToast: true });
        }
      } else if (liveSupported) {
        void runLiveTest({
          overrideVrl: synthesizedVrl,
          overrideCurrentVrl: !matchesBaseline ? compareBaseline : undefined,
          silentToast: true,
        });
        // Protect this Etch-triggered retest from being cancelled if `isDraftMode`
        // transitions `true -> false` when Etch produces VRL equal to `baselineVrl`.
        if (prevIsDraftRef.current && matchesBaseline) {
          etchAutoRetestSeqRef.current = liveReqSeqRef.current;
        }
      }
    } catch (err) {
      if (etchReqSeqRef.current !== reqId || ctrl.signal.aborted || isAbortError(err)) return;
      toast({
        title: 'Etch synthesis failed',
        description: err instanceof Error ? err.message : 'Failed to draft parser with etch.',
        variant: 'destructive',
      });
    } finally {
      if (etchReqSeqRef.current === reqId) {
        etchAbortRef.current = null;
        setEtchRunning(false);
        setEtchProgress(null);
        setEtchStartedAt(null);
      }
    }
  };

  const handlePasteKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      void handlePasteTest();
    }
  };

  const expandedRows = expandedRowsByMode[effectiveSourceMode];

  const handleToggleRow = (idx: number) => {
    setExpandedRowsByMode((prev) => {
      const next = new Set(prev[effectiveSourceMode]);
      if (next.has(idx)) next.delete(idx);
      else next.add(idx);
      return { ...prev, [effectiveSourceMode]: next };
    });
  };

  const anyExpanded = expandedRows.size > 0;

  const handleToggleAllRows = () => {
    setExpandedRowsByMode((prev) => ({
      ...prev,
      [effectiveSourceMode]: anyExpanded
        ? new Set()
        : new Set(activeEvents.map((_, i) => i)),
    }));
  };

  const handleShowEventFromDiag = (eventIndex: number) => {
    setActiveTab('events');
    setExpandedRowsByMode((prev) => {
      const next = new Set(prev[effectiveSourceMode]);
      next.add(eventIndex);
      return { ...prev, [effectiveSourceMode]: next };
    });
    requestAnimationFrame(() => {
      const rowEl = eventListRef.current?.querySelector(
        `[data-event-row-idx="${eventIndex}"]`,
      );
      if (rowEl && typeof rowEl.scrollIntoView === 'function') {
        rowEl.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      }
    });
  };

  const handleAskPivt = () => {
    openPivtPanel();
  };

  const handleAskPivtDraftRule = () => {
    const label = sourceName || sourceType;
    const count = summary.fallback;
    const prefill =
      count > 0
        ? `Draft a VRL rule for the ${count} unmatched ${count === 1 ? 'event' : 'events'} in ${label}`
        : `Review the VRL parser for ${label}`;
    openPivtPanel(prefill);
  };

  const hasResultsForCurrentMode =
    effectiveSourceMode === 'paste'
      ? pasteResults !== null
      : liveResultsByMode[effectiveSourceMode] !== null;

  const hasUnmatchedOrErrored =
    hasResultsForCurrentMode && (summary.fallback > 0 || summary.errored > 0);

  return (
    <section
      aria-label="Parsed output"
      className="flex h-full min-h-0 flex-col overflow-hidden bg-card"
    >
      {/* Right-pane header: [Parsed events] [Diagnostics] + [Draft/Fix with etch] [Ask pivt] */}
      <div className="flex min-h-[56px] shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
        <div role="tablist" aria-label="Parser tools" className="flex items-center gap-1">
          <button
            type="button"
            role="tab"
            id="parser-tab-events"
            aria-selected={activeTab === 'events'}
            onClick={() => setActiveTab('events')}
            data-testid="parser-panel-tab-events"
            className={cn(
              'relative h-8 rounded-md px-3 text-[13px] font-medium transition-colors',
              activeTab === 'events'
                ? 'bg-muted text-foreground'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            Parsed events
          </button>
          <button
            type="button"
            role="tab"
            id="parser-tab-diag"
            aria-selected={activeTab === 'diag'}
            onClick={() => setActiveTab('diag')}
            data-testid="parser-panel-tab-diag"
            className={cn(
              'relative inline-flex h-8 items-center gap-1.5 rounded-md px-3 text-[13px] font-medium transition-colors',
              activeTab === 'diag'
                ? 'bg-muted text-foreground'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            <span>Diagnostics</span>
            {problemDiagCount > 0 && (
              <span
                className={cn(
                  'font-mono text-[11px] tabular-nums',
                  errorDiagCount > 0 ? 'text-destructive' : 'text-warning',
                )}
              >
                {problemDiagCount}
              </span>
            )}
          </button>
        </div>

        {(etchAvailable || pivtAvailable) && (
          <div className="flex flex-wrap items-center gap-1.5">
            {etchAvailable && (
              <>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void handleDraftWithEtch()}
                  disabled={etchRunning}
                  data-testid="parser-draft-etch-btn"
                  title={
                    etchRunning
                      ? (etchProgress ?? 'Synthesizing OCSF parser with etch…')
                      : hasUnmatchedOrErrored
                        ? 'Draft an OCSF parser update with etch to cover unmatched events'
                        : 'Draft an OCSF parser with etch from recent or pasted raw logs'
                  }
                  className="h-8 gap-1.5 px-3 text-[12.5px] font-medium"
                >
                  {etchRunning ? (
                    <LoadingIcon variant="parse" className="h-3.5 w-3.5" />
                  ) : (
                    <Hammer className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
                  )}
                  {etchRunning
                    ? etchElapsedSec > 0
                      ? `Drafting… ${etchElapsedSec}s`
                      : 'Drafting…'
                    : hasUnmatchedOrErrored
                      ? 'Fix with etch'
                      : 'Draft with etch'}
                </Button>
                {etchRunning && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={handleCancelEtch}
                    data-testid="parser-etch-cancel-btn"
                    className="h-8 px-2 text-[12px] text-muted-foreground hover:text-foreground"
                  >
                    Cancel
                  </Button>
                )}
              </>
            )}
            {pivtAvailable && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleAskPivt}
                data-testid="parser-ask-pivt-btn"
                className="h-8 gap-1.5 px-3 text-[12.5px] font-medium"
              >
                <PivtIcon className="h-3.5 w-3.5 text-primary" />
                Ask pivt
              </Button>
            )}
          </div>
        )}
      </div>

      {/* Tab panel 1: Parsed events */}
      {activeTab === 'events' ? (
        <div
          role="tabpanel"
          aria-labelledby="parser-tab-events"
          className="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          {/* Event source & fetch controls */}
          <div className="flex shrink-0 flex-wrap items-center gap-2 px-4 pb-2.5 pt-3.5">
            <div className="min-w-[190px] flex-1">
              <Select
                value={effectiveSourceMode}
                onValueChange={(value) => setSourceMode(value as ParserTestSourceMode)}
              >
                <SelectTrigger
                  aria-label="Which events"
                  data-testid="parser-source-select"
                  className="h-9 bg-background text-[13px]"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="latest" disabled={!liveSupported}>
                    Latest events
                  </SelectItem>
                  {isOcsf && (
                    <SelectItem value="unmatched" disabled={!liveSupported}>
                      Latest that matched no rule
                    </SelectItem>
                  )}
                  <SelectItem value="paste">Paste raw logs</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {effectiveSourceMode !== 'paste' && (
              <>
                <Select
                  value={liveLimit}
                  onValueChange={(value) => setLiveLimit(value as '10' | '25' | '50')}
                  disabled={!liveSupported}
                >
                  <SelectTrigger
                    aria-label="How many events"
                    data-testid="parser-limit-select"
                    className="h-9 w-[72px] bg-background text-[13px] tabular-nums"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="10">10</SelectItem>
                    <SelectItem value="25">25</SelectItem>
                    <SelectItem value="50">50</SelectItem>
                  </SelectContent>
                </Select>

                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void handleFetchLive()}
                  disabled={!liveSupported || liveLoading}
                  data-testid="parser-fetch-events-btn"
                  title={
                    !canSearch
                      ? 'Requires search:execute permission to fetch live events'
                      : hasExtension
                        ? 'Live event fetch is unavailable for parser extensions; use Paste raw logs'
                        : undefined
                  }
                  className="h-9 gap-1.5 px-3.5 text-[13px] font-medium"
                >
                  {liveLoading ? (
                    <LoadingIcon variant="parse" className="h-3.5 w-3.5" />
                  ) : (
                    <Database className="h-3.5 w-3.5 text-muted-foreground" />
                  )}
                  {liveLoading ? 'Fetching…' : 'Fetch events'}
                </Button>
              </>
            )}
          </div>

          {/* Paste raw logs composer */}
          {effectiveSourceMode === 'paste' && (
            <div className="shrink-0 space-y-2.5 border-b border-border/60 px-4 pb-3.5 pt-1">
              <label className="block space-y-1.5">
                <span className="text-[12.5px] font-medium text-foreground">
                  Raw logs, one per line
                </span>
                <textarea
                  className="min-h-[120px] max-h-[260px] w-full resize-y rounded-md border border-border bg-background px-3 py-2.5 font-mono text-[12px] leading-[1.55] text-foreground outline-none placeholder:text-muted-foreground/60 focus:border-primary focus:ring-1 focus:ring-primary/30"
                  placeholder="Paste one or more raw events"
                  value={pasteInput}
                  onChange={(e) => {
                    pasteInputRef.current = e.target.value;
                    setPasteInput(e.target.value);
                  }}
                  onKeyDown={handlePasteKeyDown}
                  spellCheck={false}
                  data-testid="parser-paste-textarea"
                />
              </label>

              <div className="flex flex-wrap items-center justify-between gap-3">
                {isOcsf ? (
                  <label
                    htmlFor="parser-test-auto-normalize"
                    className="inline-flex cursor-pointer select-none items-center gap-2 text-[12.5px] text-muted-foreground hover:text-foreground"
                    title="Run the automatic Rust OCSF post-pass after VRL: derives enum labels and profiles, casts types, and moves leftover keys into unmapped."
                  >
                    <Checkbox
                      id="parser-test-auto-normalize"
                      checked={autoNormalize}
                      onCheckedChange={(v) => setAutoNormalize(v === true)}
                      data-testid="parser-test-auto-normalize"
                    />
                    <span>
                      Auto <Term id="ocsf">OCSF</Term> normalize
                    </span>
                  </label>
                ) : (
                  <span />
                )}

                <div className="flex items-center gap-3">
                  <span className="text-[12px] text-muted-foreground">Cmd/Ctrl + Enter</span>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => void handlePasteTest()}
                    disabled={testLoading || !pasteInput.trim()}
                    data-testid="parser-paste-test-btn"
                    className="h-8 gap-1.5 px-3.5 text-[12.5px] font-medium"
                  >
                    {testLoading ? (
                      <LoadingIcon variant="parse" className="h-3.5 w-3.5" />
                    ) : (
                      <Play className="h-3.5 w-3.5" />
                    )}
                    {pasteResults ? 'Re-test' : 'Test'}
                  </Button>
                </div>
              </div>
            </div>
          )}

          {/* Honest summary bar + collapse/changes toggle */}
          {hasResultsForCurrentMode && activeEvents.length > 0 && (
            <div className="flex shrink-0 flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-2 text-[12.5px]">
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
                  <span className="text-destructive font-medium">{summary.errorLabel}</span>
                )}
                {summary.fallback > 0 && etchAvailable && (
                  <button
                    type="button"
                    onClick={() => void handleDraftWithEtch()}
                    disabled={etchRunning}
                    data-testid="parser-fix-with-etch-banner-btn"
                    className="inline-flex items-center gap-1 font-medium text-primary hover:text-primary/80 transition-colors disabled:opacity-50"
                  >
                    {etchRunning ? (
                      <>
                        <LoadingIcon variant="parse" className="h-3 w-3" />
                        Drafting…
                      </>
                    ) : (
                      'Fix with etch'
                    )}
                  </button>
                )}
                {summary.fallback > 0 && pivtAvailable && (
                  <button
                    type="button"
                    onClick={handleAskPivtDraftRule}
                    data-testid="parser-ask-pivt-draft-rule-btn"
                    className="font-medium text-primary hover:text-primary/80 transition-colors"
                  >
                    Ask pivt to draft a rule
                  </button>
                )}
              </div>

              <div className="flex items-center gap-3">
                {summary.hasComparison ? (
                  <button
                    type="button"
                    onClick={() => setOnlyChanges((v) => !v)}
                    aria-pressed={onlyChanges}
                    data-testid="parser-toggle-only-changes"
                    className="font-medium text-primary hover:text-primary/80 transition-colors"
                  >
                    {onlyChanges ? 'Show all fields' : 'Show only changes'}
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={handleToggleAllRows}
                    aria-expanded={anyExpanded}
                    data-testid="parser-toggle-expand-all"
                    className="font-medium text-primary hover:text-primary/80 transition-colors"
                  >
                    {anyExpanded ? 'Collapse all' : 'Expand all'}
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Scrollable event results list */}
          <div
            ref={eventListRef}
            tabIndex={0}
            role="region"
            aria-label="Parsed events"
            className="min-h-0 flex-1 overflow-y-auto scroll-pt-11"
          >
            {hasResultsForCurrentMode ? (
              activeEvents.length > 0 ? (
                activeEvents.map((event, idx) => (
                  <ParserEventRow
                    key={idx}
                    event={event}
                    index={idx}
                    expanded={expandedRows.has(idx)}
                    onToggle={() => handleToggleRow(idx)}
                    onlyChanges={onlyChanges}
                    showLineLinks={!isDraftMode && !summary.hasComparison}
                    lineIndex={lineIndex}
                    highlightedLine={highlightedLine}
                    onHighlightLine={onHighlightLine}
                  />
                ))
              ) : (
                <div className="px-4 py-12 text-center text-[12.5px] text-muted-foreground">
                  {effectiveSourceMode === 'unmatched'
                    ? 'No unmatched events were returned.'
                    : 'No events were returned.'}
                </div>
              )
            ) : effectiveSourceMode !== 'paste' ? (
              <div className="px-6 py-14 text-center text-[12.5px] leading-relaxed text-muted-foreground">
                {effectiveSourceMode === 'unmatched' ? (
                  <>
                    Click <strong className="font-medium text-foreground">Fetch events</strong> to
                    pull recent events that landed on Base Event or parse fallback.
                  </>
                ) : (
                  <>
                    Click <strong className="font-medium text-foreground">Fetch events</strong> to
                    test this parser against recent ingested events.
                  </>
                )}
              </div>
            ) : (
              <div className="px-6 py-10 text-center text-[12.5px] text-muted-foreground">
                Paste raw log lines above and click{' '}
                <strong className="font-medium text-foreground">Test</strong> to inspect parsed{' '}
                {isOcsf ? 'OCSF fields' : 'fields'}.
              </div>
            )}
          </div>
        </div>
      ) : (
        /* Tab panel 2: Diagnostics */
        <div
          role="tabpanel"
          aria-labelledby="parser-tab-diag"
          className="flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          <DiagnosticsView
            diagnostics={diagnostics}
            validationResult={validationResult}
            testedCount={activeEvents.length}
            matchedCount={summary.matched}
            isOcsf={isOcsf}
            pivtAvailable={pivtAvailable}
            etchAvailable={etchAvailable}
            etchRunning={etchRunning}
            onShowLine={
              onHighlightLine
                ? (line) => onHighlightLine(line)
                : undefined
            }
            onShowEvent={handleShowEventFromDiag}
            onAskPivtDraftRule={handleAskPivtDraftRule}
            onDraftWithEtch={() => void handleDraftWithEtch()}
          />
        </div>
      )}
    </section>
  );
}
