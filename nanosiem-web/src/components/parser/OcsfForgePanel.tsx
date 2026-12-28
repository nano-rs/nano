// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Autonomous OCSF 1.10.0 Parser Forge panel (NAN-6028 / NAN-6098).
 *
 * Surfaces `/api/parsers/forge/*`:
 * - Active synthesis backend (meloD-routed provider/model or offline deterministic fallback;
 *   zero hardcoded LLM names).
 * - Quarantined fingerprints with 1-click Load or Forge directly into the workbench.
 * - Multiline-safe sample intake (NDJSON, pretty-printed JSON, XML `<Event>`, stack traces).
 * - Direct Draft Promotion (`POST /api/parsers/forge/promote`) when a validated/edited `yamlDraft`
 *   exists (zero redundant LLM cost, preserves operator edits).
 * - `DriftPolicy`-aware schema-drift telemetry with 1-click golden-regression-gated Repair & Promote.
 * - Postgres-backed Forged Parser Registry controls: Revisions drawer (`DetailSheet`), Rollback,
 *   Disable/Enable toggle, and Delete (`ConfirmDialog`).
 */

import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  Cpu,
  Hammer,
  History,
  MoreHorizontal,
  PauseCircle,
  Pencil,
  PlayCircle,
  RefreshCw,
  Rocket,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Trash2,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { EasyModeParserEditor, buildStarterIr, sanitizeIrForCompile } from './EasyModeParserEditor';
import { EtchRevisionsSheet } from './EtchRevisionsSheet';
import { ForgeAgentBundleSheet } from './ForgeAgentBundleSheet';
import { matchesScopedSource } from './etch-matching';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { InfoTip } from '@/components/ui/info-tip';
import { Input } from '@/components/ui/input';
import { Stat, StatStrip } from '@/components/ui/stat-strip';
import { StatusText } from '@/components/ui/status-text';
import { Term } from '@/components/ui/term';
import { TooltipProvider } from '@/components/ui/tooltip';
import { useAuth } from '@/contexts/AuthContext';
import { useIsOcsfOptional } from '@/hooks/useSchemaFieldMap';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import {
  FORGE_LIVE_SAMPLES_LIMIT,
  MAX_ETCH_SAMPLE_BYTES,
  MAX_ETCH_TOTAL_BYTES,
  boundEtchSamples,
  fetchSourceRawSamples,
  fetchUnmatchedOrLatestSamples,
  formatEtchSampleProgress,
  formatSamplesForTextarea,
  isAbortError,
} from '@/lib/fetch-source-samples';
import { formatUTCCompact } from '@/lib/date-utils';
import {
  fetchForgeLiveSamples,
  formatForgeProviderSummary,
  type ForgeCompileIrPreview,
  type ForgeDetectedFormat,
  type ForgeMergeMode,
  type ForgeParserIr,
  type ForgeProfileResponse,
  type ForgePromoteResponse,
  type ForgeRepairResponse,
  type ForgeRevisionItem,
  type ForgeSynthResponse,
  type ForgeValidateResponse,
  type ForgeVerificationReport,
  type QuarantinedFingerprintEntry,
} from '@/lib/api/parsers-forge';
import { cn } from '@/lib/utils';
import {
  DEFAULT_DRIFT_POLICY,
  effectiveDriftRatio,
  isDrifted,
  parseSampleLines,
} from './forge-utils';

const FORGE_STATUS_KEY = ['parsers-forge-status'] as const;

function formatDetectedFormat(fmt: ForgeDetectedFormat): string {
  if (typeof fmt === 'string') return fmt;
  if ('headers' in fmt && Array.isArray(fmt.headers)) {
    return `${fmt.kind} (${fmt.headers.length} cols)`;
  }
  return fmt.kind;
}

function pct(ratio: number): string {
  if (!Number.isFinite(ratio)) return '0.0%';
  return `${(ratio * 100).toFixed(1)}%`;
}

function formatCompactEpochMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '-';
  try {
    return formatUTCCompact(new Date(ms).toISOString());
  } catch {
    return '-';
  }
}

function formatCompactIso(iso?: string | null): string {
  if (!iso) return '-';
  try {
    return formatUTCCompact(iso);
  } catch {
    return iso;
  }
}

function truncatePreviewText(raw: string, maxChars = 180): string {
  const single = raw.replace(/\s+/g, ' ').trim();
  return single.length <= maxChars ? single : `${single.slice(0, maxChars - 1)}…`;
}

function formatEpochMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return '-';
  try {
    return new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  } catch {
    return '-';
  }
}

function formatIsoTimestamp(iso?: string | null): string {
  if (!iso) return '-';
  try {
    return new Date(iso).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  } catch {
    return iso;
  }
}

function GatePill({ label, ok }: { label: string; ok: boolean }) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 text-[11.5px]',
        ok ? 'text-muted-foreground' : 'font-medium text-destructive',
      )}
    >
      {ok ? (
        <CheckCircle2 className="w-3 h-3 shrink-0 text-success" strokeWidth={1.5} />
      ) : (
        <AlertTriangle className="w-3 h-3 shrink-0" strokeWidth={1.5} />
      )}
      {label}
    </span>
  );
}

/** Strip raw slash-delimited model paths (e.g. `accounts/foo/models/bar` -> `bar`). */
function compactModelDetail(detail: string): string {
  return detail
    .split(' / ')
    .map((part) => {
      const trimmed = part.trim();
      if (!trimmed.includes('/')) return trimmed;
      const leaf = trimmed.split('/').filter(Boolean).pop();
      return leaf || trimmed;
    })
    .join(' / ');
}

/** Format a concise additive evolution summary without middle-dot or pipe separators. */
function formatAdditiveSynthSummary(res: ForgeSynthResponse): string | null {
  if (res.evolution_mode !== 'additive') return null;
  const parts: string[] = [];
  if (typeof res.branches_added === 'number') {
    parts.push(`+${res.branches_added} ${res.branches_added === 1 ? 'rule' : 'rules'}`);
  }
  if (typeof res.fields_added === 'number') {
    parts.push(`+${res.fields_added} ${res.fields_added === 1 ? 'field' : 'fields'} added`);
  }
  if (typeof res.golden_total === 'number' && res.golden_total > 0) {
    parts.push(`${res.golden_passed ?? 0}/${res.golden_total} goldens passed`);
  }
  return parts.length > 0 ? parts.join(', ') : null;
}

function VerificationStrip({ report }: { report: ForgeVerificationReport }) {
  return (
    <div className="space-y-2 border-t border-border pt-2.5" data-testid="forge-verification-strip">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <span
          className={cn(
            'text-[11.5px] font-medium',
            report.passed ? 'text-success' : 'text-destructive',
          )}
        >
          {report.passed ? 'Checks passed' : 'Checks failed'}
        </span>
        <GatePill label="Compile" ok={report.gate1_compile_ok} />
        <GatePill label="Runtime" ok={report.gate2_runtime_ok} />
        <GatePill label="Schema" ok={report.gate3_contract_ok} />
        <GatePill label="Linter" ok={report.gate4_linter_ok} />
        <GatePill label="Coverage" ok={report.gate5_coverage_ok} />
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted-foreground tabular-nums">
        <span>
          parsed <strong className="font-mono text-foreground">{report.samples_parsed_ok}/{report.samples_tested}</strong>
        </span>
        <span>
          entity coverage <strong className="font-mono text-foreground">{pct(report.entity_coverage_score)}</strong>
        </span>
        <span>
          unmapped <strong className="font-mono text-foreground">{pct(report.unmapped_ratio)}</strong>
        </span>
        <span>
          compile <strong className="font-mono text-foreground">{report.compile_us} µs</strong>
        </span>
      </div>
      {report.errors.length > 0 && (
        <ul className="space-y-1 pt-1 border-t border-border/60">
          {report.errors.map((err, i) => (
            <li key={`${err.code}-${i}`} className="font-mono text-[11.5px] text-destructive leading-snug">
              [{err.gate} / {err.code}] {err.attribute_path ? `${err.attribute_path}: ` : ''}
              {err.message}
              {err.suggestion ? `. ${err.suggestion}` : ''}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

interface UnifiedParserRow {
  parserName: string;
  sourceType: string;
  revision: number;
  status: 'active' | 'disabled' | string;
  backendOrActor: string;
  fingerprints: string[];
  updatedLabel: string;
  updatedTitle: string;
  lastDriftBlockedReason?: string | null;
  logSourceId?: string | null;
  hasIr?: boolean | null;
  persistedInPg: boolean;
}

export interface OcsfForgePanelProps {
  /**
   * Optional target PostgreSQL Log Source ID (`lsrc_...` TypeID or UUID) to
   * activate/publish atomically when promoting from this workbench (`NAN-6201`).
   */
  logSourceId?: string;
  /** Pre-fill the source hint (e.g., from a Log Source detail page). */
  initialSourceHint?: string;
  /** Optional initial raw log sample lines. */
  initialSamples?: string[];
  /**
   * Scope telemetry and persisted parsers to a single Log Source (`NAN-6185`).
   * Hides fleet-wide quarantined fingerprints and unrelated parsers so the panel
   * feels native inside Log Source Detail (`?tab=forge`).
   */
  scopeToSource?: string;
  /** Optional additional canonical `metadata.log_source` aliases for multi-alias sources. */
  sourceSlugs?: string[];
  /** Search field used when loading live/unmatched samples (defaults to `'metadata.log_source'`). */
  searchField?: string;
  /** Optional parser name to auto-open in the Revisions drawer. */
  initialParser?: string | null;
  /** Optional revision number to auto-expand in the Revisions drawer. */
  initialRevision?: number | null;
  /**
   * Called after a parser promotion succeeds live so parent pages (e.g.
   * `LogSourceDetail`) immediately refresh source, draft status, versions, and health.
   */
  onPromoted?: () => void;
}

export function OcsfForgePanel({
  logSourceId,
  initialSourceHint,
  initialSamples,
  scopeToSource,
  sourceSlugs,
  searchField = 'metadata.log_source',
  initialParser,
  initialRevision,
  onPromoted,
}: OcsfForgePanelProps = {}) {
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const isOcsf = useIsOcsfOptional();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const samplesTextareaId = useId();

  const canView = hasPermission('parsers:view');
  const canCreate = hasPermission('parsers:create');
  const canEdit = hasPermission('parsers:edit');
  const canSearch = hasPermission('search:execute');
  const effectiveSampleSource = (scopeToSource?.trim() || initialSourceHint?.trim() || '');
  const sourceSlugsKey = (sourceSlugs ?? []).join('\0');

  const urlParserParam = initialParser?.trim() || searchParams.get('parser')?.trim() || null;
  const urlRevisionParam = useMemo(() => {
    if (initialRevision != null) return initialRevision;
    const raw = searchParams.get('revision');
    if (!raw) return null;
    const parsed = Number.parseInt(raw, 10);
    return Number.isInteger(parsed) && parsed > 0 ? parsed : null;
  }, [initialRevision, searchParams]);

  const [samplesText, setSamplesText] = useState(() =>
    initialSamples?.length ? formatSamplesForTextarea(initialSamples) : '',
  );
  const [sourceHint, setSourceHint] = useState(() => initialSourceHint ?? '');
  const [fingerprint, setFingerprint] = useState('');
  const [synthMode, setSynthMode] = useState<'auto' | 'offline'>('auto');
  const [yamlDraft, setYamlDraft] = useState('');

  // Easy Mode declarative IR editor state
  const [irDraft, setIrDraft] = useState<ForgeParserIr | null>(null);
  const [recipeYamlDraft, setRecipeYamlDraft] = useState('');
  const [compiledVrl, setCompiledVrl] = useState('');
  const [easyAutoNormalize, setEasyAutoNormalize] = useState(true);
  const [compileVerification, setCompileVerification] = useState<ForgeVerificationReport | null>(null);
  const [compilePreviews, setCompilePreviews] = useState<ForgeCompileIrPreview[]>([]);
  const [compileError, setCompileError] = useState<string | null>(null);
  const [easyDirty, setEasyDirty] = useState(false);
  const [easyEditorKey, setEasyEditorKey] = useState(0);
  const [loadingEditParser, setLoadingEditParser] = useState<string | null>(null);

  const [profileResult, setProfileResult] = useState<ForgeProfileResponse | null>(null);
  const [synthResult, setSynthResult] = useState<ForgeSynthResponse | null>(null);
  const [promoteResult, setPromoteResult] = useState<ForgePromoteResponse | null>(null);
  const [validateResult, setValidateResult] = useState<ForgeValidateResponse | null>(null);
  const [repairResult, setRepairResult] = useState<ForgeRepairResponse | null>(null);
  const [repairingParser, setRepairingParser] = useState<string | null>(null);

  // Live async job progress & elapsed timers (`NAN-6185`)
  const [synthProgress, setSynthProgress] = useState<string | null>(null);
  const [synthStartedAt, setSynthStartedAt] = useState<number | null>(null);
  const [synthElapsedSec, setSynthElapsedSec] = useState(0);
  const [repairProgress, setRepairProgress] = useState<string | null>(null);
  const [repairStartedAt, setRepairStartedAt] = useState<number | null>(null);
  const [repairElapsedSec, setRepairElapsedSec] = useState(0);
  const synthAbortRef = useRef<AbortController | null>(null);
  const repairAbortRef = useRef<AbortController | null>(null);

  // Stratified live-shape sample loading & mount auto-seed state (`NAN-6204` / `NAN-6207`)
  const [liveSampleMode, setLiveSampleMode] = useState<'all' | 'unmatched'>('all');
  const [loadingSamplesKind, setLoadingSamplesKind] = useState<'auto' | 'shapes' | 'latest' | null>(null);
  const [samplesLoadStatus, setSamplesLoadStatus] = useState<{
    tone: 'info' | 'error';
    message: string;
  } | null>(null);
  const [loadedShapesCount, setLoadedShapesCount] = useState<number>(0);
  const synthSampleMetaRef = useRef<{ samples: number; shapes: number }>({ samples: 0, shapes: 0 });
  const samplesReqSeqRef = useRef(0);
  const samplesAbortRef = useRef<AbortController | null>(null);
  const hasInitialSamples = Boolean(initialSamples && initialSamples.length > 0);
  const initialSamplesRef = useRef(initialSamples);
  initialSamplesRef.current = initialSamples;
  const samplesDirtyRef = useRef(hasInitialSamples);
  const autoSeededScopeKeyRef = useRef<string | null>(null);
  const scopeResetKey = `${logSourceId ?? ''}::${scopeToSource ?? ''}`;
  const prevScopeResetKeyRef = useRef<string>(scopeResetKey);
  const samplesTextRef = useRef(samplesText);
  samplesTextRef.current = samplesText;
  const sourceSlugsRef = useRef(sourceSlugs);
  sourceSlugsRef.current = sourceSlugs;

  // Parser management drawer & destructive confirmation state
  const [revisionsParser, setRevisionsParser] = useState<string | null>(() => urlParserParam);
  const [revisionsAutoExpand, setRevisionsAutoExpand] = useState<boolean>(() => Boolean(urlParserParam));
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [replaceConfirmOpen, setReplaceConfirmOpen] = useState(false);
  const [togglingParser, setTogglingParser] = useState<string | null>(null);
  const [agentBundleOpen, setAgentBundleOpen] = useState(false);
  const lastAutoValidatedKeyRef = useRef<string>('');
  const validateSeqRef = useRef<number>(0);

  // Abort any in-flight async polling cleanly on unmount.
  useEffect(() => {
    return () => {
      synthAbortRef.current?.abort();
      repairAbortRef.current?.abort();
      samplesReqSeqRef.current += 1;
      samplesAbortRef.current?.abort();
      samplesAbortRef.current = null;
    };
  }, []);

  // Reset sample auto-seed guards when navigating between scoped log sources.
  useEffect(() => {
    if (prevScopeResetKeyRef.current !== scopeResetKey) {
      prevScopeResetKeyRef.current = scopeResetKey;
      samplesReqSeqRef.current += 1;
      samplesAbortRef.current?.abort();
      samplesAbortRef.current = null;
      const seeded = initialSamplesRef.current;
      samplesDirtyRef.current = Boolean(seeded && seeded.length > 0);
      autoSeededScopeKeyRef.current = null;
      setLoadingSamplesKind(null);
      setSamplesLoadStatus(null);
      setLoadedShapesCount(0);
      setLiveSampleMode('all');
      setReplaceConfirmOpen(false);
      setSynthResult(null);
      setPromoteResult(null);
      setValidateResult(null);
      const nextText = seeded?.length ? formatSamplesForTextarea(seeded) : '';
      samplesTextRef.current = nextText;
      setSamplesText(nextText);
      if (initialSourceHint !== undefined) {
        setSourceHint(initialSourceHint);
      }
    }
  }, [scopeResetKey, initialSourceHint]);

  const formatLoadedShapesSummary = (
    totalShapes: number,
    unmatchedShapes: number,
    returnedShapes: number,
    fallbackSampleCount: number,
    mode: 'all' | 'unmatched',
  ) => {
    if (mode === 'unmatched') {
      const count =
        returnedShapes > 0
          ? returnedShapes
          : unmatchedShapes > 0
            ? unmatchedShapes
            : fallbackSampleCount;
      return `Loaded ${count} unmatched ${count === 1 ? 'shape' : 'shapes'}`;
    }
    const shapeCount = totalShapes > 0 ? totalShapes : returnedShapes > 0 ? returnedShapes : fallbackSampleCount;
    const base = `Loaded ${shapeCount} ${shapeCount === 1 ? 'shape' : 'shapes'}`;
    return unmatchedShapes > 0 ? `${base} (${unmatchedShapes} unmatched)` : base;
  };

  // Auto-seed raw samples once on mount / source change for source-scoped Etch (`NAN-6204` / `NAN-6207`).
  // Fleet-wide Etch (`!scopeToSource`) never auto-fetches without a source.
  useEffect(() => {
    const target = scopeToSource?.trim() ?? '';
    if (!target) return;
    if (isOcsf ? !canView : !canSearch) return;
    if (hasInitialSamples) return;
    if (samplesDirtyRef.current) return;
    if (autoSeededScopeKeyRef.current === scopeResetKey) return;
    if (samplesTextRef.current.trim().length > 0) return;

    autoSeededScopeKeyRef.current = scopeResetKey;
    samplesAbortRef.current?.abort();
    const ctrl = new AbortController();
    samplesAbortRef.current = ctrl;
    const reqId = ++samplesReqSeqRef.current;
    let settled = false;

    setLoadingSamplesKind('auto');
    setSamplesLoadStatus({
      tone: 'info',
      message: isOcsf
        ? `Loading live event shapes from ${target}…`
        : `Loading recent raw events from ${target}…`,
    });

    const loadTask = async () => {
      if (isOcsf && typeof api.parsersForge?.samples === 'function') {
        const res = await fetchForgeLiveSamples(
          {
            source_type: target,
            log_source_id: logSourceId ?? null,
            mode: 'all',
            limit: FORGE_LIVE_SAMPLES_LIMIT,
          },
          { signal: ctrl.signal },
        );
        if (
          samplesReqSeqRef.current !== reqId ||
          ctrl.signal.aborted ||
          samplesDirtyRef.current ||
          samplesTextRef.current.trim().length > 0
        ) {
          return;
        }
        const bounded = boundEtchSamples(res.samples, {
          maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
          maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
          maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
        });
        if (bounded.length === 0) {
          setLoadedShapesCount(0);
          setSamplesLoadStatus({
            tone: 'info',
            message: `No live event shapes found for ${target} in the last 24 hours — paste raw logs to begin.`,
          });
          return;
        }
        const formatted = formatSamplesForTextarea(bounded);
        samplesTextRef.current = formatted;
        setSamplesText(formatted);
        setLoadedShapesCount(Math.max(res.total_shapes_seen || 0, res.shapes.length));
        setSamplesLoadStatus({
          tone: 'info',
          message: formatLoadedShapesSummary(
            res.total_shapes_seen,
            res.unmatched_shapes_seen,
            res.shapes.length,
            bounded.length,
            'all',
          ),
        });
        return;
      }

      const res = await fetchUnmatchedOrLatestSamples({
        sourceType: target,
        sourceTypes: sourceSlugsRef.current,
        searchField,
        isOcsf,
        limit: 10,
        hours: 24,
        signal: ctrl.signal,
      });
      if (
        samplesReqSeqRef.current !== reqId ||
        ctrl.signal.aborted ||
        samplesDirtyRef.current ||
        samplesTextRef.current.trim().length > 0
      ) {
        return;
      }
      if (res.samples.length === 0) {
        setSamplesLoadStatus({
          tone: 'info',
          message: `No recent raw events found for ${target} in the last 24 hours — paste raw logs to begin.`,
        });
        return;
      }
      const formatted = formatSamplesForTextarea(res.samples);
      samplesTextRef.current = formatted;
      setSamplesText(formatted);
      setSamplesLoadStatus({
        tone: 'info',
        message:
          res.mode === 'unmatched'
            ? `Loaded ${res.samples.length} recent unmatched raw ${res.samples.length === 1 ? 'event' : 'events'} from ${target}`
            : `Loaded ${res.samples.length} recent raw ${res.samples.length === 1 ? 'event' : 'events'} from ${target}`,
      });
    };

    void loadTask()
      .catch((err) => {
        if (
          samplesReqSeqRef.current !== reqId ||
          ctrl.signal.aborted ||
          isAbortError(err) ||
          samplesDirtyRef.current
        ) {
          return;
        }
        setSamplesLoadStatus({
          tone: 'info',
          message: isOcsf
            ? `Could not auto-load live shapes from ${target} — click Load live shapes or paste raw logs.`
            : `Could not auto-load recent events from ${target} — click Load latest or paste raw logs.`,
        });
      })
      .finally(() => {
        settled = true;
        if (samplesReqSeqRef.current === reqId) {
          samplesAbortRef.current = null;
          setLoadingSamplesKind(null);
        }
      });

    return () => {
      if (!settled) {
        ctrl.abort();
        if (samplesAbortRef.current === ctrl) {
          samplesAbortRef.current = null;
        }
        if (samplesReqSeqRef.current === reqId) {
          samplesReqSeqRef.current += 1;
        }
        // Allow React StrictMode's remount to re-run the initial seed cleanly
        // even after the earlier unmount cleanup effect bumps `samplesReqSeqRef`.
        if (!samplesDirtyRef.current && autoSeededScopeKeyRef.current === scopeResetKey) {
          autoSeededScopeKeyRef.current = null;
        }
        setLoadingSamplesKind((prev) => (prev === 'auto' ? null : prev));
      }
    };
  }, [scopeResetKey, scopeToSource, logSourceId, sourceSlugsKey, searchField, canView, canSearch, isOcsf, hasInitialSamples]);

  useEffect(() => {
    if (synthStartedAt === null) {
      setSynthElapsedSec(0);
      return;
    }
    setSynthElapsedSec(Math.floor((Date.now() - synthStartedAt) / 1000));
    const timer = window.setInterval(() => {
      setSynthElapsedSec(Math.floor((Date.now() - synthStartedAt) / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [synthStartedAt]);

  useEffect(() => {
    if (repairStartedAt === null) {
      setRepairElapsedSec(0);
      return;
    }
    setRepairElapsedSec(Math.floor((Date.now() - repairStartedAt) / 1000));
    const timer = window.setInterval(() => {
      setRepairElapsedSec(Math.floor((Date.now() - repairStartedAt) / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [repairStartedAt]);

  useEffect(() => {
    if (urlParserParam) {
      setRevisionsParser(urlParserParam);
      setRevisionsAutoExpand(true);
    }
  }, [urlParserParam]);

  const statusQuery = useQuery({
    queryKey: FORGE_STATUS_KEY,
    queryFn: () => api.parsersForge.status(),
    staleTime: 15_000,
  });

  const samples = useMemo(() => parseSampleLines(samplesText), [samplesText]);
  const boundForgeSamples = (raw: ReadonlyArray<string>): string[] =>
    boundEtchSamples(raw, {
      maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
      maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
      maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
    });
  const hasYamlDraft = yamlDraft.trim().length > 0;
  const profiledFieldPaths = useMemo(() => {
    const out = new Set<string>();
    for (const cluster of profileResult?.profile.sub_clusters ?? []) {
      for (const path of Object.keys(cluster.fields ?? {})) {
        out.add(path);
      }
    }
    return Array.from(out).sort();
  }, [profileResult]);

  const compileIrMutation = useMutation({
    mutationFn: (opts: {
      ir?: ForgeParserIr;
      recipeYaml?: string;
      autoNormalize?: boolean;
      overrideSamples?: string[];
    }) =>
      api.parsersForge.compileIr({
        ...(opts.recipeYaml !== undefined
          ? { recipe_yaml: opts.recipeYaml }
          : {
              ir: (opts.ir ?? irDraft)
                ? sanitizeIrForCompile((opts.ir ?? irDraft)!)
                : undefined,
            }),
        samples: boundForgeSamples(opts.overrideSamples ?? samples),
        ocsf_auto_normalize: opts.autoNormalize ?? easyAutoNormalize,
      }),
    onSuccess: (res) => {
      setIrDraft(res.ir);
      setRecipeYamlDraft(res.recipe_yaml);
      setCompiledVrl(res.parser_vrl);
      setYamlDraft(res.parser_yaml);
      validateSeqRef.current += 1;
      lastAutoValidatedKeyRef.current = `${res.parser_yaml}::${samplesText}`;
      setEasyAutoNormalize(res.ocsf_auto_normalize);
      setCompileVerification(res.verification);
      setCompilePreviews(res.previews);
      setCompileError(null);
      setEasyDirty(false);
      setValidateResult(null);
      setPromoteResult(null);
    },
    onError: (err: Error) => {
      setCompileError(err.message);
      toast({
        title: 'Easy Mode compile failed',
        description: err.message,
        variant: 'destructive',
      });
    },
  });

  const profileMutation = useMutation({
    mutationFn: () => {
      const bounded = boundForgeSamples(samples);
      if (samples.length > 0 && bounded.length === 0) {
        return Promise.reject(
          new Error('Each raw log sample must be 128 KiB or smaller for profiling.'),
        );
      }
      return api.parsersForge.profile({ samples: bounded });
    },
    onSuccess: (res) => {
      setProfileResult(res);
      toast({
        title: 'Feed profiled',
        description: `Detected ${formatDetectedFormat(res.profile.format)} (${res.profile.total_samples} samples).`,
      });
    },
    onError: (err: Error) => {
      toast({ title: 'Profile failed', description: err.message, variant: 'destructive' });
    },
  });

  const synthMutation = useMutation({
    mutationFn: ({
      promote,
      mergeMode,
      overrideSamples,
      overrideSourceHint,
      overrideFingerprint,
    }: {
      promote: boolean;
      mergeMode?: ForgeMergeMode;
      overrideSamples?: string[];
      overrideSourceHint?: string | null;
      overrideFingerprint?: string | null;
    }) => {
      const rawSamples = overrideSamples ?? samples;
      const boundedSamples = boundEtchSamples(rawSamples, {
        maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
        maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
        maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
      });
      if (rawSamples.length > 0 && boundedSamples.length === 0) {
        return Promise.reject(
          new Error('Each raw log sample must be 128 KiB or smaller for etch synthesis.'),
        );
      }
      const activeShapesCount = overrideSamples ? 0 : loadedShapesCount;
      synthSampleMetaRef.current = {
        samples: boundedSamples.length,
        shapes: activeShapesCount,
      };
      synthAbortRef.current?.abort();
      const ctrl = new AbortController();
      synthAbortRef.current = ctrl;
      setSynthProgress(formatEtchSampleProgress(boundedSamples.length, activeShapesCount));
      setSynthStartedAt(Date.now());
      const normalizedLogSourceId = logSourceId?.trim() || undefined;
      return api.parsersForge.synth(
        {
          samples: boundedSamples,
          source_hint:
            overrideSourceHint !== undefined
              ? overrideSourceHint
              : sourceHint.trim() || null,
          fingerprint:
            overrideFingerprint !== undefined
              ? overrideFingerprint
              : fingerprint.trim() || null,
          ...(normalizedLogSourceId ? { log_source_id: normalizedLogSourceId } : {}),
          promote,
          merge_mode: mergeMode ?? 'auto',
          provider: synthMode === 'offline' ? 'offline' : null,
        },
        {
          signal: ctrl.signal,
          onProgress: (p) => {
            if (p.message) setSynthProgress(p.message);
          },
        },
      );
    },
    onSuccess: (res, vars) => {
      setSynthResult(res);
      setPromoteResult(null);
      setYamlDraft(res.parser_yaml);
      validateSeqRef.current += 1;
      lastAutoValidatedKeyRef.current = `${res.parser_yaml}::${samplesText}`;
      setValidateResult(null);
      if (res.ir) {
        setIrDraft(res.ir);
        setRecipeYamlDraft(res.recipe_yaml ?? '');
        setCompiledVrl(res.parser_vrl);
        setCompileVerification(res.verification);
        setCompilePreviews([]);
        setCompileError(null);
        setEasyDirty(false);
        setEasyEditorKey((k) => k + 1);
      }
      const additiveSummary = formatAdditiveSynthSummary(res);
      if (vars.promote && res.promoted) {
        void queryClient.invalidateQueries({ queryKey: FORGE_STATUS_KEY });
        onPromoted?.();
        const failedCount = res.failed_nodes?.length ?? 0;
        const baseDesc =
          failedCount > 0
            ? `Saved; ${res.synced_nodes?.length ?? 0} node(s) synced, ${failedCount} pending reconcile.`
            : `Live in ${res.hotswap_us} µs (gen ${res.generation ?? '-'}).`;
        toast({
          title: `Published ${res.parser_name}${res.revision ? ` (v${res.revision})` : ''}`,
          description: additiveSummary ? `${additiveSummary}. ${baseDesc}` : baseDesc,
          variant: failedCount > 0 ? 'destructive' : 'default',
        });
      } else if (vars.promote && !res.promoted) {
        toast({
          title: 'Publish blocked by checks',
          description: res.rejection_reason || 'Review check diagnostics before publishing.',
          variant: 'destructive',
        });
      } else {
        const meta = synthSampleMetaRef.current;
        const shapesSummary =
          meta.shapes > 0
            ? ` across ${meta.samples} ${meta.samples === 1 ? 'sample' : 'samples'} (${meta.shapes} ${meta.shapes === 1 ? 'event shape' : 'event shapes'})`
            : '';
        toast({
          title: res.verification.passed ? `Built ${res.parser_name}` : `Draft built (${res.parser_name})`,
          description: res.verification.passed
            ? (additiveSummary ?? `Passed all checks in ${res.rounds_used} round(s)${shapesSummary}.`)
            : res.rejection_reason || 'One or more checks failed.',
          variant: res.verification.passed ? 'default' : 'destructive',
        });
      }
    },
    onError: (err: Error) => {
      if ((err as { code?: string }).code === 'ABORTED') return;
      toast({ title: 'Forge synthesis failed', description: err.message, variant: 'destructive' });
    },
    onSettled: () => {
      setSynthProgress(null);
      setSynthStartedAt(null);
    },
  });

  const promoteDraftMutation = useMutation({
    mutationFn: () => {
      const normalizedLogSourceId = logSourceId?.trim() || undefined;
      const bounded = boundEtchSamples(samples, {
        maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
        maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
        maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
      });
      return api.parsersForge.promote({
        yaml: yamlDraft,
        source_hint: sourceHint.trim() || null,
        fingerprint: fingerprint.trim() || null,
        ...(normalizedLogSourceId ? { log_source_id: normalizedLogSourceId } : {}),
        samples: bounded.length > 0 ? bounded : undefined,
      });
    },
    onSuccess: (res) => {
      setPromoteResult(res);
      if (res.promoted) {
        void queryClient.invalidateQueries({ queryKey: FORGE_STATUS_KEY });
        if (revisionsParser === res.parser_name) {
          void queryClient.invalidateQueries({ queryKey: ['parsers-forge-revisions', res.parser_name] });
        }
        onPromoted?.();
        const failedCount = res.failed_nodes?.length ?? 0;
        toast({
          title: `Published ${res.parser_name}${res.revision ? ` (v${res.revision})` : ''}`,
          description:
            failedCount > 0
              ? `Saved without LLM re-run; ${res.synced_nodes?.length ?? 0} node(s) synced, ${failedCount} failed.`
              : `Published in ${res.hotswap_us} µs (gen ${res.generation ?? '-'}).`,
          variant: failedCount > 0 ? 'destructive' : 'default',
        });
      } else {
        toast({
          title: 'Publish blocked by checks',
          description: res.rejection_reason || 'Fix check or golden-sample errors before publishing.',
          variant: 'destructive',
        });
      }
    },
    onError: (err: Error) => {
      toast({ title: 'Publish failed', description: err.message, variant: 'destructive' });
    },
  });

  const validateMutation = useMutation({
    mutationFn: (opts: {
      silent?: boolean;
      seq: number;
      parserYaml: string;
      sampleLines: string[];
    }) => {
      const bounded = boundForgeSamples(opts.sampleLines);
      return api.parsersForge.validate({
        parser_yaml: opts.parserYaml,
        samples: bounded.length > 0 ? bounded : undefined,
      });
    },
    onSuccess: (res, opts) => {
      if (!res || opts.seq !== validateSeqRef.current) return;
      setValidateResult(res);
      if (!opts.silent) {
        toast({
          title: res.passed ? `Checks passed (${res.parser_name})` : `Checks failed (${res.parser_name})`,
          description: `Goldens ${res.golden_passed}/${res.golden_total}, OCSF ${res.ocsf_version}`,
          variant: res.passed ? 'default' : 'destructive',
        });
      }
    },
    onError: (err: Error, opts) => {
      if (opts.seq !== validateSeqRef.current) return;
      if (!opts.silent) {
        toast({ title: 'Check error', description: err.message, variant: 'destructive' });
      }
    },
  });

  const runValidation = (silent: boolean, parserYaml = yamlDraft, sampleLines = samples) => {
    const seq = ++validateSeqRef.current;
    validateMutation.mutate({ silent, seq, parserYaml, sampleLines });
  };

  // Auto-run checks whenever the operator edits or pastes parser YAML.
  useEffect(() => {
    if (!hasYamlDraft) {
      validateSeqRef.current += 1;
      lastAutoValidatedKeyRef.current = '';
      return;
    }
    const key = `${yamlDraft}::${samplesText}`;
    if (key === lastAutoValidatedKeyRef.current) return;
    const timer = window.setTimeout(() => {
      lastAutoValidatedKeyRef.current = key;
      runValidation(true, yamlDraft, samples);
    }, 450);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [yamlDraft, samplesText, hasYamlDraft]);

  const repairMutation = useMutation({
    mutationFn: ({
      parserName,
      driftedSamples,
      promote,
    }: {
      parserName: string;
      driftedSamples: string[];
      promote: boolean;
    }) => {
      repairAbortRef.current?.abort();
      const ctrl = new AbortController();
      repairAbortRef.current = ctrl;
      setRepairingParser(parserName);
      setRepairProgress('Running drift repair & golden regression gate…');
      setRepairStartedAt(Date.now());
      return api.parsersForge.repair(
        {
          parser_name: parserName,
          drifted_samples: driftedSamples,
          promote,
          provider: synthMode === 'offline' ? 'offline' : null,
        },
        {
          signal: ctrl.signal,
          onProgress: (p) => {
            if (p.message) setRepairProgress(p.message);
          },
        },
      );
    },
    onSuccess: (res) => {
      setRepairResult(res);
      if (res.repaired_yaml) {
        setYamlDraft(res.repaired_yaml);
        validateSeqRef.current += 1;
        lastAutoValidatedKeyRef.current = `${res.repaired_yaml}::${samplesText}`;
      }
      void queryClient.invalidateQueries({ queryKey: FORGE_STATUS_KEY });
      if (res.promoted_v2) {
        onPromoted?.();
      }
      toast({
        title: res.promoted_v2
          ? `Repaired & promoted ${res.parser_name}${res.revision ? ` (v${res.revision})` : ' v2'}`
          : res.promotion_allowed
            ? `Drift repair ready (${res.parser_name})`
            : `Repair blocked, v1 kept live`,
        description:
          res.blocked_reason ||
          `Goldens ${res.golden_passed}/${res.golden_total}${res.promoted_v2 ? ` (hot-swap ${res.hotswap_us} µs)` : ''}`,
        variant: res.promotion_allowed ? 'default' : 'destructive',
      });
    },
    onError: (err: Error) => {
      if ((err as { code?: string }).code === 'ABORTED') return;
      toast({ title: 'Drift repair failed', description: err.message, variant: 'destructive' });
    },
    onSettled: () => {
      setRepairingParser(null);
      setRepairProgress(null);
      setRepairStartedAt(null);
    },
  });

  const statusToggleMutation = useMutation({
    mutationFn: ({ parserName, nextStatus }: { parserName: string; nextStatus: 'active' | 'disabled' }) => {
      setTogglingParser(parserName);
      return api.parsersForge.updateStatus(parserName, { status: nextStatus });
    },
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: FORGE_STATUS_KEY });
      if (revisionsParser === res.parser_name) {
        void queryClient.invalidateQueries({ queryKey: ['parsers-forge-revisions', res.parser_name] });
      }
      toast({
        title: `${res.parser_name} ${res.status === 'disabled' ? 'disabled' : 'enabled'}`,
        description:
          res.failed_nodes && res.failed_nodes.length > 0
            ? `Updated in Postgres; ${res.failed_nodes.length} ingest node(s) pending sync.`
            : `Updated in Postgres and synced to ${res.synced_nodes?.length ?? 0} ingest node(s).`,
      });
    },
    onError: (err: Error) => {
      toast({ title: 'Status update failed', description: err.message, variant: 'destructive' });
    },
    onSettled: () => {
      setTogglingParser(null);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (parserName: string) => api.parsersForge.deleteParser(parserName),
    onSuccess: (res) => {
      setDeleteTarget(null);
      if (revisionsParser === res.parser_name) {
        void queryClient.invalidateQueries({ queryKey: ['parsers-forge-revisions', res.parser_name] });
      }
      void queryClient.invalidateQueries({ queryKey: FORGE_STATUS_KEY });
      toast({
        title: `Deleted ${res.parser_name}`,
        description: res.archived_revision
          ? `Archived final revision v${res.archived_revision} and removed active parser.`
          : 'Active parser removed from registry.',
      });
    },
    onError: (err: Error) => {
      toast({ title: 'Delete failed', description: err.message, variant: 'destructive' });
    },
  });

  const status = statusQuery.data;
  const driftPolicy = status?.drift_policy ?? DEFAULT_DRIFT_POLICY;
  const providerSummary = status ? formatForgeProviderSummary(status) : null;
  const visibleDriftTelemetry = useMemo(() => {
    const all = status?.drift_telemetry ?? [];
    if (!scopeToSource) return all;
    return all.filter((d) => matchesScopedSource([d.parser_name], scopeToSource));
  }, [status?.drift_telemetry, scopeToSource]);
  const driftedSnapshots = useMemo(
    () => visibleDriftTelemetry.filter((d) => isDrifted(d, driftPolicy)),
    [visibleDriftTelemetry, driftPolicy],
  );
  // Hide fleet-wide quarantined fingerprints when scoped to a single Log Source (`NAN-6185`).
  const quarantinedEntries: QuarantinedFingerprintEntry[] = useMemo(
    () => (scopeToSource ? [] : (status?.quarantined_entries ?? [])),
    [scopeToSource, status?.quarantined_entries],
  );

  // Merge Postgres `persisted_parsers` with live `auto_forged_parsers` so disabled or
  // newly-reconciled parsers remain visible and manageable even across pod restarts.
  const unifiedParsers: UnifiedParserRow[] = useMemo(() => {
    const byName = new Map<string, UnifiedParserRow>();
    for (const live of status?.auto_forged_parsers ?? []) {
      byName.set(live.parser_name, {
        parserName: live.parser_name,
        sourceType: live.source_type,
        revision: live.revision,
        status: live.status ?? 'active',
        backendOrActor: live.backend_used,
        fingerprints: live.fingerprints,
        updatedLabel: formatCompactEpochMs(live.updated_at_ms),
        updatedTitle: formatEpochMs(live.updated_at_ms),
        lastDriftBlockedReason: live.last_drift_blocked_reason,
        persistedInPg: false,
      });
    }
    for (const pg of status?.persisted_parsers ?? []) {
      const name = pg.name || pg.parser_name || '';
      if (!name) continue;
      const existing = byName.get(name);
      if (existing) {
        existing.revision = pg.current_revision;
        existing.status = pg.status;
        existing.persistedInPg = true;
        if (pg.log_source_id) {
          existing.logSourceId = pg.log_source_id;
        }
        if (pg.has_ir !== undefined) {
          existing.hasIr = pg.has_ir;
        }
        if (pg.fingerprint && !existing.fingerprints.includes(pg.fingerprint)) {
          existing.fingerprints = [...existing.fingerprints, pg.fingerprint];
        }
        if (pg.updated_at) {
          existing.updatedLabel = formatCompactIso(pg.updated_at);
          existing.updatedTitle = formatIsoTimestamp(pg.updated_at);
        }
      } else {
        byName.set(name, {
          parserName: name,
          sourceType: pg.source_hint || name.replace(/_ocsf$/, ''),
          revision: pg.current_revision,
          status: pg.status,
          backendOrActor: pg.updated_by ? `pg (${pg.updated_by.slice(0, 8)})` : 'postgres',
          fingerprints: pg.fingerprint ? [pg.fingerprint] : [],
          updatedLabel: formatCompactIso(pg.updated_at),
          updatedTitle: formatIsoTimestamp(pg.updated_at),
          logSourceId: pg.log_source_id ?? null,
          hasIr: pg.has_ir ?? null,
          persistedInPg: true,
        });
      }
    }
    const rows = Array.from(byName.values());
    if (!scopeToSource && !logSourceId) return rows;
    return rows.filter(
      (r) =>
        (logSourceId && r.logSourceId === logSourceId) ||
        (scopeToSource ? matchesScopedSource([r.parserName, r.sourceType], scopeToSource) : false),
    );
  }, [status?.auto_forged_parsers, status?.persisted_parsers, scopeToSource, logSourceId]);

  const handleLoadLiveShapes = async (modeOverride?: 'all' | 'unmatched') => {
    if (!canView || !effectiveSampleSource) return;
    const targetMode = modeOverride ?? liveSampleMode;
    samplesAbortRef.current?.abort();
    const ctrl = new AbortController();
    samplesAbortRef.current = ctrl;
    const reqId = ++samplesReqSeqRef.current;
    samplesDirtyRef.current = true;
    setLoadingSamplesKind('shapes');
    setSamplesLoadStatus(null);

    try {
      const res = await fetchForgeLiveSamples(
        {
          source_type: effectiveSampleSource,
          log_source_id: logSourceId ?? null,
          mode: targetMode,
          limit: FORGE_LIVE_SAMPLES_LIMIT,
        },
        { signal: ctrl.signal },
      );
      if (samplesReqSeqRef.current !== reqId || ctrl.signal.aborted) return;

      const bounded = boundEtchSamples(res.samples, {
        maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
        maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
        maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
      });
      if (bounded.length === 0) {
        const message =
          targetMode === 'unmatched'
            ? 'No unmatched or drifted shapes found — try All shapes or paste raw logs.'
            : 'No live event shapes found in the last 24 hours — paste raw logs to begin.';
        setSamplesLoadStatus({ tone: 'info', message });
        toast({
          title:
            targetMode === 'unmatched'
              ? 'No unmatched shapes found'
              : 'No live event shapes found',
          description: message,
        });
        return;
      }

      const formatted = formatSamplesForTextarea(bounded);
      samplesTextRef.current = formatted;
      setSamplesText(formatted);
      setLoadedShapesCount(
        targetMode === 'unmatched'
          ? Math.max(res.shapes.length, res.unmatched_shapes_seen || 0)
          : Math.max(res.total_shapes_seen || 0, res.shapes.length),
      );
      setSamplesLoadStatus({
        tone: 'info',
        message: formatLoadedShapesSummary(
          res.total_shapes_seen,
          res.unmatched_shapes_seen,
          res.shapes.length,
          bounded.length,
          targetMode,
        ),
      });
    } catch (err) {
      if (samplesReqSeqRef.current !== reqId || ctrl.signal.aborted || isAbortError(err)) return;
      const msg = err instanceof Error ? err.message : 'Could not fetch live event shapes.';
      setSamplesLoadStatus({ tone: 'error', message: msg });
      toast({
        title: 'Failed to load live shapes',
        description: msg,
        variant: 'destructive',
      });
    } finally {
      if (samplesReqSeqRef.current === reqId) {
        samplesAbortRef.current = null;
        setLoadingSamplesKind(null);
      }
    }
  };

  const handleLoadLatestUdmSamples = async () => {
    if (!canSearch || !effectiveSampleSource) return;
    samplesAbortRef.current?.abort();
    const ctrl = new AbortController();
    samplesAbortRef.current = ctrl;
    const reqId = ++samplesReqSeqRef.current;
    samplesDirtyRef.current = true;
    setLoadingSamplesKind('latest');
    setSamplesLoadStatus(null);

    try {
      const fetched = await fetchSourceRawSamples({
        sourceType: effectiveSampleSource,
        sourceTypes: sourceSlugs,
        searchField,
        unmatchedOnly: false,
        limit: 10,
        hours: 24,
        signal: ctrl.signal,
      });
      if (samplesReqSeqRef.current !== reqId || ctrl.signal.aborted) return;

      if (fetched.length === 0) {
        const message = 'No recent events found in the last 24 hours — paste raw logs to begin.';
        setSamplesLoadStatus({ tone: 'info', message });
        toast({
          title: 'No recent events found',
          description: message,
        });
        return;
      }

      const formatted = formatSamplesForTextarea(fetched);
      samplesTextRef.current = formatted;
      setSamplesText(formatted);
      setLoadedShapesCount(0);
      setSamplesLoadStatus({
        tone: 'info',
        message: `Loaded ${fetched.length} recent raw ${fetched.length === 1 ? 'event' : 'events'} from ${effectiveSampleSource}`,
      });
    } catch (err) {
      if (samplesReqSeqRef.current !== reqId || ctrl.signal.aborted || isAbortError(err)) return;
      const msg = err instanceof Error ? err.message : 'Could not fetch recent raw events.';
      setSamplesLoadStatus({ tone: 'error', message: msg });
      toast({
        title: 'Failed to load samples',
        description: msg,
        variant: 'destructive',
      });
    } finally {
      if (samplesReqSeqRef.current === reqId) {
        samplesAbortRef.current = null;
        setLoadingSamplesKind(null);
      }
    }
  };

  const loadQuarantinedEntry = (entry: QuarantinedFingerprintEntry) => {
    samplesReqSeqRef.current += 1;
    samplesAbortRef.current?.abort();
    samplesAbortRef.current = null;
    samplesDirtyRef.current = true;
    setLoadingSamplesKind(null);
    setSamplesLoadStatus(null);
    setLoadedShapesCount(0);
    setFingerprint(entry.fingerprint);
    setSourceHint(entry.source_hint ?? '');
    const nextSamplesText =
      entry.sample_lines && entry.sample_lines.length > 0 ? entry.sample_lines.join('\n') : '';
    samplesTextRef.current = nextSamplesText;
    setSamplesText(nextSamplesText);
    setYamlDraft('');
    validateSeqRef.current += 1;
    lastAutoValidatedKeyRef.current = '';
    setIrDraft(null);
    setRecipeYamlDraft('');
    setCompiledVrl('');
    setCompileVerification(null);
    setCompilePreviews([]);
    setCompileError(null);
    setEasyDirty(false);
    setPromoteResult(null);
    setValidateResult(null);
    setSynthResult(null);
    setProfileResult(null);
  };

  const forgeQuarantinedEntry = (entry: QuarantinedFingerprintEntry) => {
    loadQuarantinedEntry(entry);
    const entrySamples = (entry.sample_lines ?? []).filter((s) => s.trim().length > 0);
    if (entrySamples.length === 0) {
      toast({
        title: 'No sample payloads available',
        description: `Fingerprint ${entry.fingerprint} has no buffered sample lines to forge.`,
        variant: 'destructive',
      });
      return;
    }
    synthMutation.mutate({
      promote: false,
      overrideSamples: entrySamples,
      overrideSourceHint: entry.source_hint ?? null,
      overrideFingerprint: entry.fingerprint,
    });
  };

  const isValidIrShape = (val: unknown): val is ForgeParserIr =>
    typeof val === 'object' &&
    val !== null &&
    typeof (val as ForgeParserIr).parser_name === 'string' &&
    typeof (val as ForgeParserIr).router === 'object' &&
    (val as ForgeParserIr).router !== null &&
    Array.isArray((val as ForgeParserIr).router.branches);

  const openNewEasyMode = () => {
    const starter = buildStarterIr({
      sourceHint,
      samples,
      profile: profileResult,
    });
    setIrDraft(starter);
    setCompileError(null);
    setEasyDirty(false);
    setEasyEditorKey((k) => k + 1);
    compileIrMutation.mutate({ ir: starter, autoNormalize: easyAutoNormalize });
  };

  const loadRevisionIntoEditor = (rev: ForgeRevisionItem) => {
    setYamlDraft(rev.yaml_body);
    setValidateResult(null);
    setPromoteResult(null);
    if (isValidIrShape(rev.ir_json)) {
      const loadedIr = rev.ir_json;
      setIrDraft(loadedIr);
      setCompileError(null);
      setEasyDirty(false);
      setEasyEditorKey((k) => k + 1);
      const goldenRaw = (loadedIr.golden_samples ?? []).map((g) => g.raw).filter(Boolean);
      if (samples.length === 0 && goldenRaw.length > 0) {
        samplesReqSeqRef.current += 1;
        samplesAbortRef.current?.abort();
        samplesAbortRef.current = null;
        samplesDirtyRef.current = true;
        setLoadingSamplesKind(null);
        setSamplesLoadStatus(null);
        setLoadedShapesCount(0);
        const formatted = formatSamplesForTextarea(goldenRaw);
        samplesTextRef.current = formatted;
        setSamplesText(formatted);
      }
      compileIrMutation.mutate({
        ir: loadedIr,
        autoNormalize: easyAutoNormalize,
        overrideSamples: samples.length > 0 ? samples : goldenRaw,
      });
      toast({
        title: `Loaded v${rev.revision} in Easy Mode`,
        description: 'Edit mappings visually or via Recipe YAML, then click Publish.',
      });
    } else {
      setIrDraft(null);
      toast({
        title: `Loaded v${rev.revision} into editor`,
        description: 'Inspect the draft or click Publish directly without re-running an LLM.',
      });
    }
  };

  const editPersistedParser = async (parserName: string) => {
    setLoadingEditParser(parserName);
    try {
      const resp = await api.parsersForge.revisions(parserName);
      const latest = resp.revisions[0];
      if (!latest) {
        toast({
          title: `No saved revision for ${parserName}`,
          description: 'Promote a revision first or inspect it via the Revisions drawer.',
          variant: 'destructive',
        });
        return;
      }
      loadRevisionIntoEditor(latest);
    } catch (err) {
      toast({
        title: `Failed to load ${parserName}`,
        description: err instanceof Error ? err.message : 'Unable to fetch parser revisions.',
        variant: 'destructive',
      });
    } finally {
      setLoadingEditParser(null);
    }
  };

  const activeParserCount = unifiedParsers.filter((p) => p.status !== 'disabled').length;

  // Detect whether an active forged parser already exists for the current scope/source hint
  // or linked `logSourceId` (handling unhinted `_forged_<hex>` names) so the workbench clearly
  // indicates default additive evolution (existing rules preserved).
  const activeTargetParser = useMemo(() => {
    const targetSlug = sourceHint.trim() || scopeToSource?.trim() || '';
    const targetLsId = logSourceId?.trim() || '';
    if (!targetSlug && !targetLsId) return null;
    return (
      unifiedParsers.find(
        (p) =>
          p.status !== 'disabled' &&
          ((targetLsId && p.logSourceId === targetLsId) ||
            (targetSlug && matchesScopedSource([p.parserName, p.sourceType], targetSlug))),
      ) ?? null
    );
  }, [unifiedParsers, sourceHint, scopeToSource, logSourceId]);

  return (
    <TooltipProvider delayDuration={200}>
    <div className="mt-5 space-y-6 min-w-0" data-testid="ocsf-forge-panel">
      {/* Header & Active Provider Strip */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <h2 className="text-[12.5px] font-semibold text-foreground">etch: Auto-Parser &amp; Drift Repair</h2>
                {status && (
                  <span className="font-mono text-[11.5px] text-muted-foreground">
                    OCSF {status.ocsf_version}
                  </span>
                )}
              </div>
              <p className="text-[12px] text-muted-foreground mt-0.5">
                Build, check, publish, and repair <Term id="ocsf">OCSF</Term> parsers from sample logs and live drift telemetry.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {providerSummary && (
              <div
                className={cn(
                  'inline-flex h-8 items-center gap-1.5 px-1 text-[11.5px]',
                  providerSummary.isOffline ? 'text-muted-foreground' : 'text-foreground',
                )}
                data-testid="forge-active-provider"
                title={providerSummary.detail}
              >
                {providerSummary.isOffline ? (
                  <Cpu className="w-3 h-3 shrink-0" strokeWidth={1.5} />
                ) : (
                  <PivtIcon
                    className={cn(
                      'w-3 h-3 shrink-0',
                      (synthMutation.isPending || repairMutation.isPending) && 'animate-spin',
                    )}
                  />
                )}
                <span>{providerSummary.modeLabel}:</span>
                <strong className="font-mono text-[11.5px] font-medium">{compactModelDetail(providerSummary.detail)}</strong>
              </div>
            )}
            {status?.auto_heal && (
              <Link
                to="/settings/etch"
                data-testid="forge-auto-heal-badge"
                title={
                  status.auto_heal.effective_enabled
                    ? `nano/etch auto-heal is active (${status.auto_heal.heals_today}/${status.auto_heal.max_heals_per_day} today). Click to configure or disable in Settings.`
                    : 'nano/etch auto-heal is disabled. Click to enable in Settings.'
                }
                className={cn(
                  'inline-flex h-8 items-center gap-1.5 px-1 text-[11.5px] transition-colors hover:underline',
                  status.auto_heal.effective_enabled ? 'text-success' : 'text-muted-foreground',
                )}
              >
                <span>Auto-heal:</span>
                <strong className="font-semibold">
                  {status.auto_heal.effective_enabled ? 'On' : 'Off'}
                </strong>
              </Link>
            )}
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-8 text-[12px]"
              onClick={() => void statusQuery.refetch()}
              disabled={statusQuery.isFetching}
            >
              <RefreshCw className={cn('w-3 h-3 mr-1', statusQuery.isFetching && 'animate-spin')} strokeWidth={1.5} />
              Refresh
            </Button>
          </div>
        </div>

        {statusQuery.isLoading && !status && (
          <div className="flex items-center gap-2 text-[11.5px] text-muted-foreground py-2">
            <LoadingIcon variant="parse" className="w-3.5 h-3.5" />
            Loading Forge engine telemetry…
          </div>
        )}

        {statusQuery.error && (
          <div role="alert" className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-[11.5px] text-destructive">
            {(statusQuery.error as Error).message || 'Failed to load etch status.'}
          </div>
        )}

        {status && (
          <StatStrip data-testid="forge-kpi-grid">
            <Stat
              label="Quarantined"
              value={status.quarantined_fingerprints.toLocaleString()}
              unit="fingerprints"
              sub={`${status.quarantined_events.toLocaleString()} events held`}
            />
            <Stat
              label="Auto-forged"
              value={unifiedParsers.length.toLocaleString()}
              unit="parsers"
              sub={`${status.total_parsers_loaded.toLocaleString()} total, gen ${status.registry_generation}`}
            />
            <Stat
              label="Drift alerts"
              value={driftedSnapshots.length}
              valueClassName={driftedSnapshots.length > 0 ? 'text-warning' : undefined}
              sub={`${status.drift_telemetry.length} tracked parser${status.drift_telemetry.length === 1 ? '' : 's'}`}
            />
            <Stat
              label="Execution mode"
              value={status.mode === 'in_process' ? 'In-process' : 'Live ingest proxy'}
              title={status.auto_parsers_dir ?? undefined}
              sub={
                status.ingest_nodes_configured && status.ingest_nodes_configured > 0
                  ? `${status.ingest_nodes_healthy ?? 0}/${status.ingest_nodes_configured} ingest nodes`
                  : 'Local runtime'
              }
            />
          </StatStrip>
        )}
      </section>

      {/* Quarantined Fingerprints (live multi-node aggregated entries) */}
      {quarantinedEntries.length > 0 && (
        <section data-testid="forge-quarantine-table">
          <div className="pb-2 flex flex-wrap items-baseline gap-x-3 gap-y-1">
            <h3 className="text-[12.5px] font-semibold text-foreground">Quarantined fingerprints</h3>
            <span className="text-[11.5px] text-muted-foreground">Load samples or 1-click Forge directly</span>
          </div>
          <div className="min-w-0">
            <table className="w-full table-fixed text-[11.5px] tabular-nums">
              <thead>
                <tr className="border-b border-border text-left text-[11.5px] text-muted-foreground">
                  <th className="py-1.5 pr-3 font-medium w-[190px]">Fingerprint</th>
                  <th className="py-1.5 pr-3 font-medium w-[90px]">Tenant</th>
                  <th className="py-1.5 pr-3 font-medium text-right w-[74px]">Events</th>
                  <th className="py-1.5 pr-3 font-medium">Sample preview</th>
                  <th className="py-1.5 font-medium text-right w-[184px]">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {quarantinedEntries.map((entry) => {
                  const firstSample = entry.sample_lines?.[0] ?? '';
                  return (
                  <tr key={entry.fingerprint} className="hover:bg-card/50">
                    <td
                      className="py-1.5 pr-3 font-mono text-[11.5px] text-foreground truncate"
                      title={entry.fingerprint}
                    >
                      {entry.fingerprint}
                    </td>
                    <td
                      className="py-1.5 pr-3 font-mono text-[11.5px] text-muted-foreground truncate"
                      title={entry.tenant_id || 'default'}
                    >
                      {entry.tenant_id || 'default'}
                    </td>
                    <td className="py-1.5 pr-3 font-mono text-[11.5px] text-right">{entry.event_count.toLocaleString()}</td>
                    <td
                      className="py-1.5 pr-3 font-mono text-[11.5px] text-muted-foreground truncate"
                      title={firstSample ? firstSample.slice(0, 1000) : undefined}
                    >
                      {firstSample ? truncatePreviewText(firstSample) : '-'}
                    </td>
                    <td className="py-1.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          className="h-7 px-2 text-[11px]"
                          onClick={() => loadQuarantinedEntry(entry)}
                        >
                          Load in Forge
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          className="h-7 px-2 text-[11px]"
                          aria-label={`Forge ${entry.fingerprint}`}
                          disabled={!canCreate || synthMutation.isPending || !(entry.sample_lines && entry.sample_lines.length > 0)}
                          title={!canCreate ? 'Requires parsers:create permission' : 'Load quarantined samples and synthesize draft parser'}
                          onClick={() => forgeQuarantinedEntry(entry)}
                        >
                          <Hammer className="w-3 h-3 mr-1" strokeWidth={1.5} />
                          Forge
                        </Button>
                      </div>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* 1-Click Forge / Profile / Validate / Direct Promote Workbench */}
      <section className="space-y-3 border-t border-border pt-5" data-testid="forge-workbench">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <h3 className="text-[12.5px] font-semibold text-foreground">Parser Workbench</h3>
          <div className="inline-flex items-center gap-1 text-[12px]">
            <button
              type="button"
              onClick={() => setSynthMode('auto')}
              className={cn(
                'h-8 rounded-md px-2.5',
                synthMode === 'auto' ? 'bg-muted text-foreground font-medium' : 'text-muted-foreground hover:text-foreground',
              )}
            >
              Active provider
            </button>
            <button
              type="button"
              onClick={() => setSynthMode('offline')}
              className={cn(
                'h-8 rounded-md px-2.5',
                synthMode === 'offline' ? 'bg-muted text-foreground font-medium' : 'text-muted-foreground hover:text-foreground',
              )}
            >
              Offline deterministic
            </button>
          </div>
        </div>

        <div className="grid gap-2.5 sm:grid-cols-2">
          <label className="space-y-1">
            <span className="text-[11px] font-medium text-muted-foreground">Source hint (optional)</span>
            <Input
              aria-label="Source hint"
              value={sourceHint}
              onChange={(e) => setSourceHint(e.target.value)}
              placeholder="e.g. acme_firewall"
              className="h-8 font-mono text-[12px]"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[11px] font-medium text-muted-foreground">Quarantined fingerprint (optional)</span>
            <Input
              aria-label="Quarantined fingerprint"
              value={fingerprint}
              onChange={(e) => setFingerprint(e.target.value)}
              placeholder="auto-computed from first sample if blank"
              className="h-8 font-mono text-[12px]"
            />
          </label>
        </div>

        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5">
            <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
              <label
                htmlFor={samplesTextareaId}
                className="text-[11px] font-medium text-muted-foreground"
              >
                Raw log samples (NDJSON, multiline JSON/XML, or stack traces)
              </label>
              <span className="font-mono text-[11.5px] text-muted-foreground tabular-nums">
                {samples.length} sample{samples.length === 1 ? '' : 's'}
              </span>
            </div>
            {effectiveSampleSource && (isOcsf ? canView : canSearch) && (
              <div className="flex flex-wrap items-center gap-1.5">
                {isOcsf ? (
                  <>
                    <div
                      role="group"
                      aria-label="Live shape filter mode"
                      className="inline-flex items-center rounded-md border border-border p-0.5 text-[11.5px]"
                    >
                      <button
                        type="button"
                        aria-pressed={liveSampleMode === 'all'}
                        disabled={loadingSamplesKind !== null}
                        onClick={() => setLiveSampleMode('all')}
                        data-testid="forge-sample-mode-all"
                        className={cn(
                          'h-6 rounded-sm px-2 transition-colors',
                          liveSampleMode === 'all'
                            ? 'bg-muted font-medium text-foreground'
                            : 'text-muted-foreground hover:text-foreground',
                        )}
                      >
                        All shapes
                      </button>
                      <button
                        type="button"
                        aria-pressed={liveSampleMode === 'unmatched'}
                        disabled={loadingSamplesKind !== null}
                        onClick={() => setLiveSampleMode('unmatched')}
                        data-testid="forge-sample-mode-unmatched"
                        className={cn(
                          'h-6 rounded-sm px-2 transition-colors',
                          liveSampleMode === 'unmatched'
                            ? 'bg-muted font-medium text-foreground'
                            : 'text-muted-foreground hover:text-foreground',
                        )}
                      >
                        Unmatched &amp; drifted
                      </button>
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-7 gap-1.5 px-2.5 text-[11.5px]"
                      disabled={loadingSamplesKind !== null}
                      onClick={() => void handleLoadLiveShapes()}
                      data-testid="forge-load-live-shapes-btn"
                    >
                      {loadingSamplesKind === 'shapes' && (
                        <LoadingIcon variant="parse" className="h-3 w-3" />
                      )}
                      Load live shapes
                    </Button>
                  </>
                ) : (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1.5 px-2.5 text-[11.5px]"
                    disabled={loadingSamplesKind !== null}
                    onClick={() => void handleLoadLatestUdmSamples()}
                    data-testid="forge-load-latest-btn"
                  >
                    {loadingSamplesKind === 'latest' && (
                      <LoadingIcon variant="parse" className="h-3 w-3" />
                    )}
                    Load latest
                  </Button>
                )}
              </div>
            )}
          </div>
          <textarea
            id={samplesTextareaId}
            aria-label="Raw log samples"
            rows={4}
            value={samplesText}
            onChange={(e) => {
              samplesDirtyRef.current = true;
              if (loadingSamplesKind !== null || samplesAbortRef.current !== null) {
                samplesReqSeqRef.current += 1;
                samplesAbortRef.current?.abort();
                samplesAbortRef.current = null;
                setLoadingSamplesKind(null);
              }
              samplesTextRef.current = e.target.value;
              setSamplesLoadStatus(null);
              setLoadedShapesCount(0);
              setSamplesText(e.target.value);
            }}
            placeholder='{"ts":"2026-11-27T01:00:00Z","src_ip":"10.0.0.5","dst_ip":"198.51.100.7","action":"allow"}'
            className="w-full rounded-md border border-border bg-background px-2.5 py-2 font-mono text-[11px] text-foreground placeholder:text-muted-foreground/60 focus:outline-none focus:border-primary"
          />
          {samplesLoadStatus && (
            <p
              data-testid="forge-samples-status"
              className={cn(
                'flex items-center gap-1.5 text-[11.5px] tabular-nums',
                samplesLoadStatus.tone === 'error' ? 'text-destructive' : 'text-muted-foreground',
              )}
            >
              {loadingSamplesKind === 'auto' && (
                <LoadingIcon variant="parse" className="h-3 w-3 shrink-0" />
              )}
              <span>{samplesLoadStatus.message}</span>
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {hasYamlDraft ? (
            <Button
              type="button"
              size="sm"
              className="h-8 text-[12px]"
              disabled={!canEdit || promoteDraftMutation.isPending}
              title={!canEdit ? 'Requires parsers:edit permission' : 'Run checks and publish this parser live'}
              onClick={() => promoteDraftMutation.mutate()}
            >
              {promoteDraftMutation.isPending ? (
                <LoadingIcon variant="parse" className="w-3 h-3 mr-1" />
              ) : (
                <Rocket className="w-3.5 h-3.5 mr-1" strokeWidth={1.5} />
              )}
              Publish
            </Button>
          ) : (
            <Button
              type="button"
              size="sm"
              className="h-8 text-[12px]"
              disabled={!canCreate || samples.length === 0 || synthMutation.isPending}
              title={!canCreate ? 'Requires parsers:create permission' : 'Build an OCSF parser draft from the sample logs'}
              onClick={() => synthMutation.mutate({ promote: false })}
            >
              {synthMutation.isPending ? (
                <LoadingIcon variant="parse" className="w-3 h-3 mr-1" />
              ) : (
                <Hammer className="w-3.5 h-3.5 mr-1" strokeWidth={1.5} />
              )}
              Build parser
            </Button>
          )}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-8 text-[12px] gap-1"
                data-testid="forge-more-actions"
              >
                <MoreHorizontal className="w-3.5 h-3.5" strokeWidth={1.5} />
                More
                <ChevronDown className="w-3 h-3 text-muted-foreground" strokeWidth={1.5} />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" className="min-w-[190px]">
              {hasYamlDraft && (
                <DropdownMenuItem
                  disabled={!canCreate || samples.length === 0 || synthMutation.isPending}
                  onSelect={() => synthMutation.mutate({ promote: false })} className="gap-2"
                >
                  <Hammer className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
                  Rebuild parser
                </DropdownMenuItem>
              )}
              {hasYamlDraft && (
                <DropdownMenuItem
                  disabled={validateMutation.isPending}
                  onSelect={() => runValidation(false)} className="gap-2"
                >
                  <ShieldCheck className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
                  Run checks
                </DropdownMenuItem>
              )}
              <DropdownMenuItem
                disabled={samples.length === 0 || profileMutation.isPending}
                onSelect={() => profileMutation.mutate()} className="gap-2"
              >
                <Activity className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
                Profile samples
              </DropdownMenuItem>
              <DropdownMenuItem
                disabled={compileIrMutation.isPending}
                onSelect={openNewEasyMode}
                data-testid="forge-easy-mode-btn" className="gap-2"
              >
                <SlidersHorizontal className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
                {irDraft ? 'Reset Easy Mode' : 'Easy Mode'}
              </DropdownMenuItem>
              {(hasYamlDraft || synthResult || validateResult || promoteResult) && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    data-testid="forge-agent-bundle-btn"
                    onSelect={() => setAgentBundleOpen(true)} className="gap-2"
                  >
                    <Terminal className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
                    Hand off to agent
                  </DropdownMenuItem>
                </>
              )}
              {activeTargetParser && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    data-testid="forge-replace-scratch-btn"
                    disabled={!canCreate || samples.length === 0 || synthMutation.isPending}
                    onSelect={() => setReplaceConfirmOpen(true)}
                    className="gap-2 text-destructive focus:text-destructive"
                  >
                    <RefreshCw className="w-3.5 h-3.5" strokeWidth={1.5} />
                    Rebuild from scratch (replace)
                  </DropdownMenuItem>
                </>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
          {activeTargetParser && (
            <div
              data-testid="forge-additive-indicator"
              className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px] text-muted-foreground"
            >
              {activeTargetParser.hasIr === false ? (
                <>
                  <span className="text-warning">
                    Custom <Term id="vrl">VRL</Term> parser
                    {activeTargetParser.revision != null ? (
                      <>
                        {' '}
                        <span className="font-mono text-foreground">v{activeTargetParser.revision}</span>
                      </>
                    ) : null}
                  </span>
                  <span>Use More to rebuild from scratch (replace)</span>
                </>
              ) : (
                <>
                  <span>
                    Additive update
                    {activeTargetParser.revision != null ? (
                      <>
                        {' '}to{' '}
                        <span className="font-mono text-foreground">v{activeTargetParser.revision}</span>
                      </>
                    ) : null}
                  </span>
                  <span>Existing rules preserved</span>
                </>
              )}
            </div>
          )}
          {synthMutation.isPending && (
            <span
              data-testid="forge-synth-progress"
              className="inline-flex items-center gap-1.5 text-[11px] text-muted-foreground tabular-nums"
            >
              <LoadingIcon variant="parse" className="w-3 h-3 shrink-0" />
              <span>{synthProgress ?? 'Synthesizing parser…'}</span>
              <span className="font-mono">{synthElapsedSec}s</span>
            </span>
          )}
          {validateMutation.isPending && (
            <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
              <LoadingIcon variant="parse" className="w-3 h-3" />
              Running checks…
            </span>
          )}
        </div>

        {/* Stage-1 Profile output */}
        {profileResult && (
          <div className="border-t border-border pt-2.5 space-y-1.5" data-testid="forge-profile-result">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
              <span>
                <span className="text-muted-foreground">Envelope:</span>{' '}
                <span className="font-mono text-foreground">{profileResult.profile.envelope}</span>
              </span>
              <span>
                <span className="text-muted-foreground">Format:</span>{' '}
                <span className="font-mono text-foreground">{formatDetectedFormat(profileResult.profile.format)}</span>
              </span>
              <span>
                <span className="text-muted-foreground">Sub-clusters:</span>{' '}
                <span className="font-mono tabular-nums text-foreground">{profileResult.profile.sub_clusters.length}</span>
              </span>
            </div>
            {profileResult.profile.sub_clusters.map((cluster) => (
              <div key={cluster.cluster_id} className="font-mono text-[11.5px] text-muted-foreground">
                <span className="text-foreground">{cluster.cluster_id}</span> ({cluster.sample_count} samples) →{' '}
                {cluster.candidate_classes.slice(0, 3).map((c) => `${c.class_name} (${c.class_uid}, ${pct(c.score)})`).join(', ') || 'no class match'}
              </div>
            ))}
          </div>
        )}

        {/* Direct Draft Promote outcome */}
        {promoteResult && (
          <div className="space-y-2" data-testid="forge-promote-result">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px]">
              <span className="font-semibold text-foreground">{promoteResult.parser_name}</span>
              {promoteResult.revision != null && (
                <span className="text-muted-foreground">v{promoteResult.revision}</span>
              )}
              {promoteResult.promoted ? (
                <span className="inline-flex items-center gap-x-2 text-success text-[11.5px]">
                  <span className="font-sans">Direct promoted</span>
                  <span>gen {promoteResult.generation ?? '-'}</span>
                  <span>{promoteResult.hotswap_us} µs</span>
                </span>
              ) : (
                <span className="font-sans text-destructive text-[11.5px]">
                  Promotion rejected
                </span>
              )}
              {promoteResult.synced_nodes && (
                <span className="text-muted-foreground">
                  synced {promoteResult.synced_nodes.length}/{promoteResult.fanout_nodes ?? promoteResult.synced_nodes.length}
                </span>
              )}
            </div>
            {promoteResult.rejection_reason && (
              <p className="text-[11px] font-mono text-destructive">{promoteResult.rejection_reason}</p>
            )}
            {promoteResult.failed_nodes && promoteResult.failed_nodes.length > 0 && (
              <ul className="space-y-0.5 font-mono text-[11.5px] text-warning">
                {promoteResult.failed_nodes.map((f, idx) => (
                  <li key={`${f.node}-${idx}`}>
                    • {f.node}{f.status ? ` (HTTP ${f.status})` : ''}: {f.error}
                  </li>
                ))}
              </ul>
            )}
            {promoteResult.verification && <VerificationStrip report={promoteResult.verification} />}
          </div>
        )}

        {/* Synthesis outcome */}
        {synthResult && !promoteResult && (
          <div className="space-y-2" data-testid="forge-synth-result">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px]">
              <span className="font-semibold text-foreground">{synthResult.parser_name}</span>
              <span className="text-muted-foreground">source_type={synthResult.source_type}</span>
              <span className="text-muted-foreground">backend={synthResult.backend_used}</span>
              <span className="text-muted-foreground">rounds={synthResult.rounds_used}</span>
              {synthResult.promoted ? (
                <span className="inline-flex items-center gap-x-2 text-success text-[11.5px]">
                  <span className="font-sans">Promoted</span>
                  <span>gen {synthResult.generation ?? '-'}</span>
                  <span>{synthResult.hotswap_us} µs</span>
                </span>
              ) : (
                <span className="font-sans text-muted-foreground text-[11.5px]">
                  Draft
                </span>
              )}
            </div>
            {synthResult.evolution_mode === 'additive' && (() => {
              const additiveHealthy =
                synthResult.verification.passed &&
                (typeof synthResult.golden_total !== 'number' ||
                  synthResult.golden_total === 0 ||
                  (synthResult.golden_passed ?? 0) >= synthResult.golden_total);
              return (
              <div
                data-testid="forge-additive-summary"
                className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground tabular-nums"
              >
                <span className={additiveHealthy ? 'font-medium text-success' : 'font-medium text-destructive'}>
                  Additive update
                  {synthResult.prior_revision != null ? (
                    <>
                      {' '}from <span className="font-mono">v{synthResult.prior_revision}</span>
                    </>
                  ) : null}
                </span>
                {typeof synthResult.branches_added === 'number' && (
                  <span>
                    <strong className="font-mono text-foreground">+{synthResult.branches_added}</strong>{' '}
                    {synthResult.branches_added === 1 ? 'rule' : 'rules'}
                  </span>
                )}
                {typeof synthResult.fields_added === 'number' && (
                  <span>
                    <strong className="font-mono text-foreground">+{synthResult.fields_added}</strong>{' '}
                    {synthResult.fields_added === 1 ? 'field' : 'fields'} added
                  </span>
                )}
                {typeof synthResult.golden_total === 'number' && synthResult.golden_total > 0 && (
                  <span>
                    <strong className="font-mono text-foreground">
                      {synthResult.golden_passed ?? 0}/{synthResult.golden_total}
                    </strong>{' '}
                    goldens passed
                  </span>
                )}
              </div>
              );
            })()}
            {synthResult.rejection_reason && (
              <p className="text-[11px] font-mono text-destructive">{synthResult.rejection_reason}</p>
            )}
            <VerificationStrip report={synthResult.verification} />
          </div>
        )}

        {/* Easy Mode Mapper OR raw parser.yaml inspector / direct promote editor */}
        {irDraft ? (
          <EasyModeParserEditor
            key={easyEditorKey}
            ir={irDraft}
            recipeYaml={recipeYamlDraft}
            compiledVrl={compiledVrl}
            parserYaml={yamlDraft}
            autoNormalize={easyAutoNormalize}
            samples={samples}
            profiledFieldPaths={profiledFieldPaths}
            verification={compileVerification}
            previews={compilePreviews}
            compiling={compileIrMutation.isPending}
            compileError={compileError}
            dirty={easyDirty}
            onIrChange={(next) => {
              setIrDraft(next);
              setEasyDirty(true);
            }}
            onRecipeYamlChange={(next) => {
              setRecipeYamlDraft(next);
              setEasyDirty(true);
            }}
            onAutoNormalizeChange={(next) => {
              setEasyAutoNormalize(next);
              setEasyDirty(true);
            }}
            onParserYamlChange={(next) => setYamlDraft(next)}
            onCompileFromIr={(overrideIr, overrideAuto) =>
              compileIrMutation.mutate({
                ir: overrideIr ?? irDraft,
                autoNormalize: overrideAuto ?? easyAutoNormalize,
              })
            }
            onCompileFromRecipeYaml={(overrideYaml) =>
              compileIrMutation.mutate({
                recipeYaml: overrideYaml ?? recipeYamlDraft,
                autoNormalize: easyAutoNormalize,
              })
            }
            onCloseEasyMode={() => setIrDraft(null)}
          />
        ) : (
          <label className="block space-y-1">
            <div className="flex items-baseline gap-3">
              <span className="text-[11px] font-medium text-muted-foreground">
                <code className="font-mono text-foreground/80">parser.yaml</code> (editable, checks run automatically)
              </span>
              {hasYamlDraft && (
                <button
                  type="button"
                  className="text-[11px] text-muted-foreground hover:text-foreground"
                  onClick={() => {
                    setYamlDraft('');
                    validateSeqRef.current += 1;
                    lastAutoValidatedKeyRef.current = '';
                    setPromoteResult(null);
                    setValidateResult(null);
                  }}
                >
                  Clear draft
                </button>
              )}
            </div>
            <textarea
              aria-label="Parser YAML"
              rows={5}
              value={yamlDraft}
              onChange={(e) => setYamlDraft(e.target.value)}
              placeholder="Build a parser above, open Easy Mode from More, or paste parser.yaml to check and publish…"
              className="w-full rounded-md border border-border bg-background px-2.5 py-2 font-mono text-[11px] text-foreground placeholder:text-muted-foreground/60 focus:outline-none focus:border-primary"
            />
          </label>
        )}

        {validateResult && (
          <div className="space-y-2" data-testid="forge-validate-result">
            <div className="flex flex-wrap items-center gap-3 text-[11px]">
              <span className={validateResult.passed ? 'text-success font-semibold' : 'text-destructive font-semibold'}>
                {validateResult.passed ? 'Checks passed' : 'Checks failed'}
              </span>
              <span className="font-mono text-muted-foreground tabular-nums">
                goldens {validateResult.golden_passed}/{validateResult.golden_total}
              </span>
              <span className="font-mono text-muted-foreground">OCSF {validateResult.ocsf_version}</span>
            </div>
            {validateResult.golden_failures.length > 0 && (
              <ul className="space-y-0.5 font-mono text-[11.5px] text-destructive">
                {validateResult.golden_failures.map((f, idx) => (
                  <li key={idx}>• {f}</li>
                ))}
              </ul>
            )}
            <VerificationStrip report={validateResult.verification} />
          </div>
        )}
      </section>

      {/* Live Schema-Drift Telemetry & 1-Click Drift Repair */}
      <section data-testid="forge-drift-section" className="min-w-0">
        <div className="pb-2 flex flex-wrap items-center gap-x-4 gap-y-1">
          <div className="inline-flex items-center gap-1.5">
            <h3 className="text-[12.5px] font-semibold text-foreground">Live Schema-Drift Telemetry</h3>
            <InfoTip label="About live schema-drift telemetry">
              Etch watches live ingested events to detect vendor schema changes before fields stop mapping to OCSF.
            </InfoTip>
          </div>
          <div className="flex flex-wrap items-center gap-x-3 text-[11px] text-muted-foreground tabular-nums">
            <span>Policy: ≥{driftPolicy.min_events} events</span>
            <span>fallback &gt;{pct(driftPolicy.max_fallback_ratio)}</span>
            <span>spike &gt;{pct(driftPolicy.max_unmapped_spike_ratio)}</span>
          </div>
          {repairMutation.isPending && (
            <span
              data-testid="forge-repair-progress"
              className="inline-flex items-center gap-1.5 text-[11px] text-muted-foreground tabular-nums"
            >
              <LoadingIcon variant="parse" className="w-3 h-3 shrink-0" />
              <span>{repairProgress ?? 'Running drift repair…'}</span>
              <span className="font-mono">{repairElapsedSec}s</span>
            </span>
          )}
        </div>

        {repairResult && (
          <div className="pb-3 space-y-1.5" data-testid="forge-repair-result">
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
              <span className="font-semibold text-foreground">{repairResult.parser_name}</span>
              <span
                className={cn(
                  'font-sans text-[11.5px]',
                  repairResult.promoted_v2
                    ? 'text-success'
                    : repairResult.promotion_allowed
                      ? 'text-primary'
                      : 'text-warning',
                )}
              >
                {repairResult.promoted_v2
                  ? `v2 promoted (${repairResult.hotswap_us} µs)`
                  : repairResult.v1_kept_live
                    ? 'v1 kept live'
                    : 'Dry run'}
              </span>
              <span className="text-muted-foreground">
                goldens {repairResult.golden_passed}/{repairResult.golden_total}
              </span>
              {repairResult.backend_used && (
                <span className="text-muted-foreground">backend={repairResult.backend_used}</span>
              )}
            </div>
            {repairResult.blocked_reason && (
              <p className="font-mono text-[11.5px] text-warning">{repairResult.blocked_reason}</p>
            )}
            {repairResult.regression_errors.length > 0 && (
              <ul className="space-y-0.5 font-mono text-[11.5px] text-destructive">
                {repairResult.regression_errors.map((err, i) => (
                  <li key={i}>• {err}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        {!status || visibleDriftTelemetry.length === 0 ? (
          <div className="border-t border-border py-4 text-[12px] text-muted-foreground">
            {scopeToSource
              ? `No schema drift recorded for ${scopeToSource}.`
              : 'No schema drift recorded across active parsers.'}
          </div>
        ) : (
          <div className="min-w-0">
            <table className="w-full table-fixed text-[11.5px] tabular-nums">
              <thead>
                <tr className="border-b border-border text-left text-[11.5px] text-muted-foreground">
                  <th className="py-1.5 pr-3 font-medium">Parser</th>
                  <th className="py-1.5 pr-3 font-medium w-[84px]">
                    <span className="inline-flex items-center gap-1">
                      <span>State</span>
                      <InfoTip variant="inline" label="About drift state">
                        Healthy vs Drifted. A parser flips to Drifted when Fallback % or Unmapped Spike % exceeds the active drift policy thresholds.
                      </InfoTip>
                    </span>
                  </th>
                  <th className="py-1.5 pr-3 font-medium text-right w-[74px]">Events</th>
                  <th className="py-1.5 pr-3 font-medium text-right w-[104px]">
                    <span className="inline-flex items-center justify-end gap-1">
                      <span>Fallback %</span>
                      <InfoTip variant="inline" label="About fallback percentage">
                        Share of recent events that fell back to generic/base parsing instead of matching the parser&apos;s structured OCSF mappings.
                      </InfoTip>
                    </span>
                  </th>
                  <th className="py-1.5 pr-3 font-medium text-right w-[140px]">
                    <span className="inline-flex items-center justify-end gap-1">
                      <span>Unmapped Spike %</span>
                      <InfoTip variant="inline" label="About unmapped spike percentage">
                        Share of recent events containing newly observed <Term nested id="unmapped-field">unmapped fields</Term> not seen in the parser&apos;s baseline schema.
                      </InfoTip>
                    </span>
                  </th>
                  <th className="py-1.5 pr-3 font-medium">
                    <span className="inline-flex items-center gap-1">
                      <span>Novel Unmapped Keys</span>
                      <InfoTip variant="inline" label="About novel unmapped keys">
                        New raw field paths showing up in live logs that the current parser does not map to OCSF yet (used as input to Preview repair and Repair &amp; publish).
                      </InfoTip>
                    </span>
                  </th>
                  <th className="py-1.5 font-medium text-right w-[224px]">Repair</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {visibleDriftTelemetry.map((snap) => {
                  const drifted = isDrifted(snap, driftPolicy);
                  const ratio = effectiveDriftRatio(snap);
                  const busy = repairMutation.isPending && repairingParser === snap.parser_name;
                  return (
                    <tr key={snap.parser_name} className="hover:bg-card/50">
                      <td className="py-1.5 pr-3 font-mono text-[11.5px] min-w-0">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="text-foreground truncate" title={snap.parser_name}>
                            {snap.parser_name}
                          </span>
                          {snap.auto_forged && (
                            <span className="shrink-0 font-sans text-[11px] text-muted-foreground">
                              auto
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-1.5 pr-3 text-[11px]">
                        <span
                          data-testid={`drift-badge-${snap.parser_name}`}
                          className={cn('font-medium', drifted ? 'text-destructive' : 'text-success')}
                          title={`Effective drift ratio: ${pct(ratio)}`}
                        >
                          {drifted ? 'Drifted' : 'Healthy'}
                        </span>
                      </td>
                      <td className="py-1.5 pr-3 font-mono text-[11.5px] text-right">{snap.total_events.toLocaleString()}</td>
                      <td
                        className={cn(
                          'py-1.5 pr-3 font-mono text-[11px] text-right',
                          snap.fallback_ratio > driftPolicy.max_fallback_ratio ? 'text-warning' : 'text-muted-foreground',
                        )}
                      >
                        {pct(snap.fallback_ratio)}
                      </td>
                      <td
                        className={cn(
                          'py-1.5 pr-3 font-mono text-[11px] text-right',
                          snap.unmapped_spike_ratio > driftPolicy.max_unmapped_spike_ratio ? 'text-warning' : 'text-muted-foreground',
                        )}
                      >
                        {pct(snap.unmapped_spike_ratio)}
                      </td>
                      <td
                        className="py-1.5 pr-3 font-mono text-[11px] text-muted-foreground min-w-0"
                        title={snap.novel_unmapped_keys.length > 0 ? snap.novel_unmapped_keys.join(', ') : undefined}
                      >
                        {snap.novel_unmapped_keys.length > 0 ? (
                          <div className="flex items-center gap-x-2 overflow-hidden">
                            {snap.novel_unmapped_keys.slice(0, 3).map((k) => (
                              <span
                                key={k}
                                className={cn('truncate max-w-[110px]', drifted ? 'text-warning' : 'text-muted-foreground')}
                              >
                                {k}
                              </span>
                            ))}
                            {snap.novel_unmapped_keys.length > 3 && (
                              <span className="shrink-0 text-muted-foreground">+{snap.novel_unmapped_keys.length - 3}</span>
                            )}
                          </div>
                        ) : (
                          '-'
                        )}
                      </td>
                      <td className="py-1.5 text-right">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-7 px-2 text-[11px]"
                            disabled={!canEdit || repairMutation.isPending || (!drifted && snap.unmapped_key_spike_samples.length === 0)}
                            title={!canEdit ? 'Requires parsers:edit permission' : undefined}
                            onClick={() =>
                              repairMutation.mutate({
                                parserName: snap.parser_name,
                                driftedSamples: snap.unmapped_key_spike_samples,
                                promote: false,
                              })
                            }
                          >
                            {busy ? <LoadingIcon variant="parse" className="w-3 h-3" /> : 'Preview repair'}
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            className="h-7 px-2 text-[11px]"
                            disabled={!canEdit || repairMutation.isPending || (!drifted && snap.unmapped_key_spike_samples.length === 0)}
                            title={!canEdit ? 'Requires parsers:edit permission' : undefined}
                            onClick={() =>
                              repairMutation.mutate({
                                parserName: snap.parser_name,
                                driftedSamples: snap.unmapped_key_spike_samples,
                                promote: true,
                              })
                            }
                          >
                            Repair &amp; publish
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Persisted Auto-Forged Parser Registry + Lifecycle Controls */}
      <section data-testid="forge-inventory-section" className="min-w-0">
        <div className="pb-2 flex flex-wrap items-baseline gap-x-3">
          <h3 className="text-[12.5px] font-semibold text-foreground">Persisted Auto-Forged Parsers</h3>
          <span className="text-[11px] text-muted-foreground tabular-nums">{activeParserCount} active</span>
        </div>
        {unifiedParsers.length === 0 ? (
          <div className="border-t border-border py-4 text-[12px] text-muted-foreground">
            {scopeToSource
              ? `No auto-built parser published for ${scopeToSource} yet.`
              : 'No auto-built parsers published yet. Paste raw log samples above, click Build parser, then Publish.'}
          </div>
        ) : (
          <div className="min-w-0">
            <table className="w-full table-fixed text-[11.5px] tabular-nums">
              <thead>
                <tr className="border-b border-border text-left text-[11.5px] text-muted-foreground">
                  <th className="py-1.5 pr-3 font-medium">Parser</th>
                  <th className="py-1.5 pr-3 font-medium w-[70px]">Status</th>
                  <th className="py-1.5 pr-3 font-medium w-[112px]">Source Type</th>
                  <th className="py-1.5 pr-3 font-medium w-[44px]">Rev</th>
                  <th className="py-1.5 pr-3 font-medium w-[96px]">Backend</th>
                  <th className="py-1.5 pr-3 font-medium w-[124px]">Fingerprints</th>
                  <th className="py-1.5 pr-3 font-medium w-[98px]">Updated</th>
                  <th className="py-1.5 font-medium text-right w-[252px]">Manage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {unifiedParsers.map((p) => {
                  const isDisabled = p.status === 'disabled';
                  const toggling = statusToggleMutation.isPending && togglingParser === p.parserName;
                  const firstFp = p.fingerprints[0] ?? null;
                  const extraFpCount = Math.max(0, p.fingerprints.length - 1);
                  return (
                    <tr key={p.parserName} className="hover:bg-card/50">
                      <td className="py-1.5 pr-3 font-mono text-[11.5px] text-foreground min-w-0">
                        <div className="truncate" title={p.parserName}>{p.parserName}</div>
                        {p.lastDriftBlockedReason && (
                          <div className="text-[11px] text-warning mt-0.5 truncate" title={p.lastDriftBlockedReason}>
                            {p.lastDriftBlockedReason}
                          </div>
                        )}
                      </td>
                      <td className="py-1.5 pr-3 text-[11px]">
                        <StatusText tone={isDisabled ? 'warning' : 'success'}>
                          {isDisabled ? 'Disabled' : 'Active'}
                        </StatusText>
                      </td>
                      <td
                        className="py-1.5 pr-3 font-mono text-[11.5px] text-muted-foreground truncate"
                        title={p.sourceType}
                      >
                        {p.sourceType}
                      </td>
                      <td className="py-1.5 pr-3 font-mono text-[11.5px]">v{p.revision}</td>
                      <td
                        className="py-1.5 pr-3 font-mono text-[11px] text-muted-foreground truncate"
                        title={p.backendOrActor}
                      >
                        {p.backendOrActor}
                      </td>
                      <td
                        className="py-1.5 pr-3 font-mono text-[11px] text-muted-foreground"
                        title={p.fingerprints.length > 0 ? p.fingerprints.join(', ') : undefined}
                      >
                        {firstFp ? (
                          <div className="flex items-center gap-1 min-w-0">
                            <span className="truncate max-w-[92px]">{firstFp}</span>
                            {extraFpCount > 0 && (
                              <span className="shrink-0 text-muted-foreground/80">+{extraFpCount}</span>
                            )}
                          </div>
                        ) : (
                          '-'
                        )}
                      </td>
                      <td
                        className="py-1.5 pr-3 font-mono text-[11px] text-muted-foreground truncate"
                        title={p.updatedTitle}
                      >
                        {p.updatedLabel}
                      </td>
                      <td className="py-1.5 text-right">
                        <div className="inline-flex items-center gap-1">
                          {p.persistedInPg && (
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              className="h-7 px-1.5 text-[11px]"
                              disabled={loadingEditParser === p.parserName}
                              onClick={() => void editPersistedParser(p.parserName)}
                              title={`Load latest revision of ${p.parserName} into Easy Mode`}
                            >
                              {loadingEditParser === p.parserName ? (
                                <LoadingIcon variant="parse" className="w-3 h-3 mr-1" />
                              ) : (
                                <Pencil className="w-3 h-3 mr-1" strokeWidth={1.5} />
                              )}
                              Edit
                            </Button>
                          )}
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-7 px-1.5 text-[11px]"
                            onClick={() => {
                              setRevisionsAutoExpand(false);
                              setRevisionsParser(p.parserName);
                            }}
                          >
                            <History className="w-3 h-3 mr-1" strokeWidth={1.5} />
                            Revisions
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-7 px-1.5 text-[11px]"
                            disabled={!canEdit || toggling}
                            title={!canEdit ? 'Requires parsers:edit permission' : undefined}
                            onClick={() =>
                              statusToggleMutation.mutate({
                                parserName: p.parserName,
                                nextStatus: isDisabled ? 'active' : 'disabled',
                              })
                            }
                          >
                            {toggling ? (
                              <LoadingIcon variant="parse" className="w-3 h-3" />
                            ) : isDisabled ? (
                              <>
                                <PlayCircle className="w-3 h-3 mr-1" strokeWidth={1.5} />
                                Enable
                              </>
                            ) : (
                              <>
                                <PauseCircle className="w-3 h-3 mr-1" strokeWidth={1.5} />
                                Disable
                              </>
                            )}
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-7 px-1.5 text-[11px] text-destructive hover:text-destructive"
                            disabled={!canEdit || deleteMutation.isPending}
                            title={!canEdit ? 'Requires parsers:edit permission' : `Delete ${p.parserName}`}
                            onClick={() => setDeleteTarget(p.parserName)}
                          >
                            <Trash2 className="w-3 h-3" strokeWidth={1.5} />
                            <span className="sr-only">Delete {p.parserName}</span>
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Immutable Revisions & Rollback Drawer */}
      <EtchRevisionsSheet
        parserName={revisionsParser}
        initialRevision={urlRevisionParam}
        autoExpandCurrent={revisionsAutoExpand}
        canEdit={canEdit}
        onLoadDraft={loadRevisionIntoEditor}
        onRolledBack={(res) => {
          if (res.parser_yaml) {
            setYamlDraft(res.parser_yaml);
            validateSeqRef.current += 1;
            lastAutoValidatedKeyRef.current = `${res.parser_yaml}::${samplesText}`;
          }
        }}
        onClose={() => {
          setRevisionsParser(null);
          setRevisionsAutoExpand(false);
          if (searchParams.has('parser') || searchParams.has('revision')) {
            const next = new URLSearchParams(searchParams);
            next.delete('parser');
            next.delete('revision');
            setSearchParams(next, { replace: true });
          }
        }}
      />

      {/* Coding-Agent Handoff Drawer */}
      <ForgeAgentBundleSheet
        open={agentBundleOpen}
        onOpenChange={setAgentBundleOpen}
        logSourceSlug={
          sourceHint.trim() ||
          synthResult?.source_type ||
          validateResult?.parser_name ||
          'custom_source'
        }
        fingerprint={fingerprint.trim() || synthResult?.fingerprint || null}
        ocsfVersion={
          synthResult?.ocsf_version ||
          validateResult?.ocsf_version ||
          status?.ocsf_version ||
          '1.10.0'
        }
        samples={samples}
        parserYaml={yamlDraft || promoteResult?.parser_yaml || synthResult?.parser_yaml || null}
        parserVrl={promoteResult?.vrl_code || synthResult?.vrl_code || synthResult?.parser_vrl || null}
        verification={
          validateResult?.verification ??
          promoteResult?.verification ??
          synthResult?.verification ??
          null
        }
        rejectionReason={promoteResult?.rejection_reason ?? synthResult?.rejection_reason ?? null}
      />

      {/* Destructive Rebuild From Scratch Confirmation */}
      <ConfirmDialog
        open={replaceConfirmOpen}
        onOpenChange={setReplaceConfirmOpen}
        title={`Rebuild ${activeTargetParser?.parserName ?? 'parser'} from scratch?`}
        description={
          <>
            This replaces all existing rules in{' '}
            <span className="font-mono text-foreground font-medium">
              {activeTargetParser?.parserName}
            </span>
            {activeTargetParser?.revision != null ? (
              <>
                {' '}(<span className="font-mono">v{activeTargetParser.revision}</span>)
              </>
            ) : null}{' '}
            using only the current sample logs instead of merging additively.
          </>
        }
        confirmLabel="Rebuild from scratch"
        variant="danger"
        loading={synthMutation.isPending}
        confirmDisabled={samples.length === 0}
        onConfirm={() => {
          if (synthMutation.isPending || samples.length === 0) return;
          setReplaceConfirmOpen(false);
          synthMutation.mutate({ promote: false, mergeMode: 'replace' });
        }}
      />

      {/* Destructive Delete Confirmation */}
      <ConfirmDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title={`Delete forged parser ${deleteTarget ?? ''}?`}
        description={
          <>
            This archives a final immutable deletion marker in PostgreSQL, removes{' '}
            <span className="font-mono text-foreground font-medium">{deleteTarget}</span> from active routing,
            and notifies all configured ingest nodes.
          </>
        }
        confirmLabel="Delete Parser"
        variant="danger"
        loading={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteTarget) {
            deleteMutation.mutate(deleteTarget);
          }
        }}
      />
    </div>
    </TooltipProvider>
  );
}
