// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * First-event confirmation + live `ocsf-forge` auto-parse (NAN-2599 / NAN-4922 / NAN-6106).
 *
 * Polls `GET /api/log-sources/{id}/connect-status` until events become searchable.
 * When `autoParse` is enabled (the Add source Connect step), it also:
 *   1. Pulls and previews the live incoming raw logs (`raw_data` / `message`).
 *   2. Automatically synthesizes an OCSF 1.10.0 parser via `ocsf-forge` (two-step
 *      `synth(promote: false)` -> `promote` when AI is active & all 5 gates pass,
 *      with automatic single fallback to `provider: 'offline'` if the configured
 *      AI endpoint is unreachable).
 *   3. Presents direct next-step actions:
 *      - **Review / edit parser** (jumps straight into the VRL editor preloaded
 *        with live samples and synthesized VRL)
 *      - **Finish & view in search** (opens Search scoped to `metadata.log_source`)
 *      - **Promote draft** / **Finish with coding agent** (`DetailSheet`) when
 *        running Open-Core / deterministic draft or a gated AI draft.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronRight,
  Circle,
  Code,
  Hammer,
  History,
  Info,
  Radio,
  Rocket,
  Search,
  Terminal,
  X,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { SamplePreviewCard } from '@/components/add-data/SamplePreviewCard';
import { ForgeAgentBundleSheet } from '@/components/parser/ForgeAgentBundleSheet';
import { selectDiverseSamples } from '@/components/parser/forge-utils';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { MetaRow } from '@/components/ui/page-header';
import { StatusText } from '@/components/ui/status-text';
import { Term } from '@/components/ui/term';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useIsOcsfOptional } from '@/hooks/useSchemaFieldMap';
import { useToast } from '@/hooks/use-toast';

import { api } from '@/lib/api';
import { CONNECT_STATUS_QUERY_KEY, connectDetailQueryKey } from '@/lib/api/log-source-connect';
import {
  fetchForgeLiveSamples,
  formatForgeProviderSummary,
  isBackparseJobActive,
  logSourceBackparseQueryKey,
  selectBestForgeDraft,
  shouldSkipAutoPivtUpgrade,
  type BackparseJobSnapshot,
  type ForgeBackparseSummary,
  type ForgePromoteResponse,
  type ForgeStatusResponse,
  type ForgeSynthResponse,
  type ForgeVerificationReport,
} from '@/lib/api/parsers-forge';
import {
  FORGE_LIVE_SAMPLES_LIMIT,
  MAX_ETCH_SAMPLE_BYTES,
  MAX_ETCH_TOTAL_BYTES,
  boundEtchSamples,
  isAbortError,
  mergeEtchSampleBatches,
} from '@/lib/fetch-source-samples';
import { formatTimeUTC } from '@/lib/date-utils';
import { nplFieldEquals } from '@/lib/npl-quote';
import {
  FIRST_EVENT_POLL_MS,
  RECEIVED_TARGET_MS,
  SEARCHABLE_TARGET_MS,
  firstEventFacts,
  firstEventSteps,
  formatElapsed,
  isCloudPullProtocol,
  troubleshootingHints,
  type FirstEventStep,
  type TroubleshootingHint,
} from '@/lib/first-event';
import { cn } from '@/lib/utils';
import { extractRawLogSample } from '@/lib/raw-log-sample';

/** Stop polling a credential nobody has sent to after this long (resume with the button). */
const MAX_WAIT_MS = 30 * 60 * 1000;
const AUTO_PARSE_FETCH_LIMIT = 200;
const AUTO_PARSE_SAMPLE_LIMIT = 36;

export interface FirstEventAutoParseHandoff {
  samples: string[];
  vrl: string;
  forgeResult: ForgeSynthResponse | null;
}

const FORGE_SAMPLE_FIELDS =
  'raw_data, message, class_uid, class_name, metadata.log_source, metadata.product.name';

function rawEventSample(event: Record<string, unknown>): string {
  return extractRawLogSample(event);
}

function pct(ratio: number): string {
  if (!Number.isFinite(ratio)) return '0.0%';
  return `${(ratio * 100).toFixed(1)}%`;
}

function canonicalSourceSlug(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length > 5 && trimmed.slice(-5).toLowerCase() === '_ocsf') {
    return trimmed.slice(0, -5);
  }
  return trimmed;
}

const OCSF_CLASS_NAMES: Record<number, string> = {
  0: 'Base Event',
  1001: 'File System Activity',
  1002: 'Kernel Extension Activity',
  1003: 'Kernel Activity',
  1004: 'Memory Activity',
  1005: 'Module Activity',
  1006: 'Scheduled Job Activity',
  1007: 'Process Activity',
  1008: 'Event Log Activity',
  1009: 'Script Activity',
  2001: 'Security Finding',
  2002: 'Vulnerability Finding',
  2003: 'Compliance Finding',
  2004: 'Detection Finding',
  2005: 'Incident Finding',
  2006: 'Data Security Finding',
  2007: 'Application Security Posture Finding',
  3001: 'Account Change',
  3002: 'Authentication',
  3003: 'Authorize Session',
  3004: 'Entity Management',
  3005: 'User Access Management',
  3006: 'Group Management',
  4001: 'Network Activity',
  4002: 'HTTP Activity',
  4003: 'DNS Activity',
  4004: 'DHCP Activity',
  4005: 'RDP Activity',
  4006: 'SMB Activity',
  4007: 'SSH Activity',
  4008: 'FTP Activity',
  4009: 'Email Activity',
  4010: 'Network File Activity',
  4011: 'Email File Activity',
  4012: 'Email URL Activity',
  4013: 'NTP Activity',
  4014: 'Tunnel Activity',
  5001: 'Device Inventory Info',
  5002: 'Device Config State',
  5003: 'User Inventory Info',
  5004: 'Operating System Patch State',
  5019: 'Software Info',
  6001: 'Web Resources Activity',
  6002: 'Application Lifecycle',
  6003: 'API Activity',
  6004: 'Web Resource Access Activity',
  6005: 'Datastore Activity',
  6006: 'File Hosting Activity',
  6007: 'Scan Activity',
  6008: 'Application Error',
  7001: 'Remediation Activity',
  7002: 'File Remediation Activity',
  7003: 'Process Remediation Activity',
  7004: 'Network Remediation Activity',
  8001: 'Drone Flights Activity',
};

interface TargetOcsfClass {
  uid: number;
  name: string;
  count: number;
  label: string;
}

function deriveTargetOcsfClasses(report: ForgeVerificationReport): TargetOcsfClass[] {
  const sampleNames = new Map<number, string>();
  const sampleCounts = new Map<number, number>();
  for (const sample of report.parsed_samples ?? []) {
    if (!sample || typeof sample !== 'object') continue;
    const rawUid = sample.class_uid;
    const uid = typeof rawUid === 'number' ? rawUid : typeof rawUid === 'string' ? Number(rawUid) : Number.NaN;
    if (!Number.isInteger(uid) || uid < 0) continue;
    sampleCounts.set(uid, (sampleCounts.get(uid) ?? 0) + 1);
    const rawName = sample.class_name;
    if (typeof rawName === 'string' && rawName.trim() && !sampleNames.has(uid)) {
      sampleNames.set(uid, rawName.trim());
    }
  }

  const counts = new Map<number, number>();
  for (const [rawUid, rawCount] of Object.entries(report.class_uid_distribution ?? {})) {
    const uid = Number(rawUid);
    const count = Number(rawCount);
    if (!Number.isInteger(uid) || uid < 0 || !Number.isFinite(count) || count <= 0) continue;
    counts.set(uid, count);
  }
  if (counts.size === 0) {
    for (const [uid, count] of sampleCounts.entries()) {
      counts.set(uid, count);
    }
  }

  return Array.from(counts.entries())
    .map(([uid, count]) => {
      const name = sampleNames.get(uid) ?? OCSF_CLASS_NAMES[uid] ?? 'OCSF Event';
      return {
        uid,
        name,
        count,
        label: `${uid} ${name}`,
      };
    })
    .sort((a, b) => {
      if (b.count !== a.count) return b.count - a.count;
      if (a.uid === 0 && b.uid !== 0) return 1;
      if (b.uid === 0 && a.uid !== 0) return -1;
      return a.uid - b.uid;
    });
}

function backparsedRecentCount(summary?: ForgeBackparseSummary | null): number {
  if (!summary) return 0;
  if (summary.rows_reclassified > 0) return summary.rows_reclassified;
  if (summary.rows_reparsed > 0) return summary.rows_reparsed;
  return 0;
}

function formatPromoteToastDescription(
  ocsfVersion: string,
  backparse?: ForgeBackparseSummary | null,
): string {
  const parts = [`OCSF ${ocsfVersion} parser is now live`];
  const recentCount = backparsedRecentCount(backparse);
  if (recentCount > 0) {
    parts.push(`back-parsed ${recentCount.toLocaleString()} recent events into OCSF`);
  }
  if (backparse?.slow_job) {
    parts.push('older history queued in slow lane');
  }
  return parts.join(', ');
}

function StepIcon({ step }: { step: FirstEventStep }) {
  if (step.state === 'done') {
    return (
      <span
        className={cn(
          'w-4 h-4 rounded-full inline-flex items-center justify-center border',
          step.overTarget ? 'border-warning/60 text-warning' : 'border-success/60 text-success',
        )}
      >
        <Check className="w-2.5 h-2.5" strokeWidth={1.5} />
      </span>
    );
  }
  if (step.state === 'active') return <LoadingIcon variant="parse" className="w-4 h-4 text-primary" strokeWidth={1.5} />;
  return <Circle className="w-4 h-4 text-muted-foreground/40" strokeWidth={1.5} />;
}

function RowStatusIcon({ state }: { state: 'done' | 'active' | 'pending' | 'warn' }) {
  if (state === 'done') {
    return (
      <span className="w-4 h-4 rounded-full inline-flex items-center justify-center border border-success/60 text-success">
        <Check className="w-2.5 h-2.5" strokeWidth={1.5} />
      </span>
    );
  }
  if (state === 'warn') {
    return (
      <span className="w-4 h-4 rounded-full inline-flex items-center justify-center border border-warning/60 text-warning">
        <AlertTriangle className="w-2.5 h-2.5" strokeWidth={1.5} />
      </span>
    );
  }
  if (state === 'active') return <LoadingIcon variant="parse" className="w-4 h-4 text-primary" strokeWidth={1.5} />;
  return <Circle className="w-4 h-4 text-muted-foreground/40" strokeWidth={1.5} />;
}

function CompactGatePill({ label, ok }: { label: string; ok: boolean }) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 px-1.5 py-0.5 rounded border font-mono text-[10px] tabular-nums',
        ok
          ? 'bg-success/10 text-success border-success/25'
          : 'bg-destructive/10 text-destructive border-destructive/30',
      )}
    >
      {ok ? (
        <CheckCircle2 className="w-2.5 h-2.5 shrink-0" strokeWidth={1.5} />
      ) : (
        <AlertTriangle className="w-2.5 h-2.5 shrink-0" strokeWidth={1.5} />
      )}
      {label}
    </span>
  );
}

function CompactVerificationBox({
  report,
  backendUsed,
  upgrading = false,
}: {
  report: ForgeVerificationReport;
  backendUsed?: string | null;
  upgrading?: boolean;
}) {
  const targetClasses = deriveTargetOcsfClasses(report);
  const onlyBaseClass = targetClasses.length > 0 && targetClasses.every((c) => c.uid === 0);
  const warnings = report.warnings ?? [];

  return (
    <div
      className="rounded-md border border-border bg-background/60 p-2.5 space-y-2"
      data-testid="first-event-verification-strip"
    >
      <div className="flex flex-wrap items-center gap-1.5">
        <StatusText
          tone={report.passed ? 'success' : upgrading ? 'warning' : 'danger'}
          dot={!report.passed}
        >
          {report.passed ? '5-Gate Pass' : upgrading ? 'Draft (upgrading)' : '5-Gate Failed'}
        </StatusText>
        <CompactGatePill label="G1" ok={report.gate1_compile_ok} />
        <CompactGatePill label="G2" ok={report.gate2_runtime_ok} />
        <CompactGatePill label="G3" ok={report.gate3_contract_ok} />
        <CompactGatePill label="G4" ok={report.gate4_linter_ok} />
        <CompactGatePill label="G5" ok={report.gate5_coverage_ok} />
        {targetClasses.length > 0 && (
          <span
            data-testid="first-event-target-class-badge"
            title={
              onlyBaseClass
                ? 'Events mapped to OCSF Base Event (class 0). Review target class before promoting'
                : `Target OCSF class${targetClasses.length === 1 ? '' : 'es'}: ${targetClasses.map((c) => c.label).join(', ')}`
            }
            className={cn(
              'inline-flex items-center gap-1.5 px-1.5 py-0.5 rounded border text-[10.5px] font-medium tabular-nums',
              onlyBaseClass
                ? 'bg-warning/10 text-warning border-warning/35'
                : 'bg-primary/10 text-foreground border-primary/30',
            )}
          >
            <span className="text-muted-foreground font-normal">
              {targetClasses.length === 1 ? 'OCSF class' : 'OCSF classes'}
            </span>
            <span className="font-mono">{targetClasses.map((c) => c.label).join(', ')}</span>
          </span>
        )}
      </div>
      <MetaRow className="gap-x-3.5 text-[10.5px] tabular-nums">
        <span>
          Parsed <strong className="font-mono text-foreground">{report.samples_parsed_ok}/{report.samples_tested}</strong>
        </span>
        <span>
          Coverage <strong className="font-mono text-foreground">{pct(report.entity_coverage_score)}</strong>
        </span>
        <span>
          Unmapped <strong className="font-mono text-foreground">{pct(report.unmapped_ratio)}</strong>
        </span>
        {backendUsed && (
          <span>
            Backend <strong className="font-mono text-foreground">{backendUsed}</strong>
          </span>
        )}
      </MetaRow>
      {warnings.length > 0 && !upgrading && (
        <details
          data-testid="first-event-verification-warnings"
          className="group pt-1 border-t border-border/50"
        >
          <summary className="list-none cursor-pointer select-none inline-flex items-center gap-1.5 font-mono text-[10.5px] text-muted-foreground hover:text-foreground transition-colors [&::-webkit-details-marker]:hidden">
            <ChevronRight
              className="w-3 h-3 shrink-0 transition-transform group-open:rotate-90"
              strokeWidth={1.5}
            />
            <span>
              {warnings.length} optional tuning {warnings.length === 1 ? 'note' : 'notes'} (non-blocking)
            </span>
          </summary>
          <ul className="mt-1.5 space-y-1 rounded border border-border/70 bg-muted/30 px-2 py-1.5">
            {warnings.slice(0, 4).map((warn, i) => (
              <li
                key={`${warn.code}-${i}`}
                className="font-mono text-[10.5px] text-muted-foreground leading-snug"
              >
                [{warn.gate} / {warn.code}] {warn.attribute_path ? `${warn.attribute_path}: ` : ''}
                {warn.message}
                {warn.suggestion ? ` (${warn.suggestion})` : ''}
              </li>
            ))}
          </ul>
        </details>
      )}
      {report.errors.length > 0 && (
        upgrading ? (
          <div className="pt-1.5 border-t border-border/60 font-mono text-[10.5px] text-muted-foreground">
            pivt is upgrading this parser to resolve {report.errors.length} gate diagnostic{report.errors.length === 1 ? '' : 's'}…
          </div>
        ) : (
          <ul className="space-y-1 pt-1.5 border-t border-border/60">
            {report.errors.slice(0, 4).map((err, i) => (
              <li key={`${err.code}-${i}`} className="font-mono text-[10.5px] text-destructive leading-snug">
                [{err.gate} / {err.code}] {err.attribute_path ? `${err.attribute_path}: ` : ''}
                {err.message}
                {err.suggestion ? ` (${err.suggestion})` : ''}
              </li>
            ))}
          </ul>
        )
      )}
    </div>
  );
}

function HintRow({ hint, parserHref }: { hint: TroubleshootingHint; parserHref?: string }) {
  const tone =
    hint.tone === 'error'
      ? 'border-destructive/40 bg-destructive/[0.04]'
      : hint.tone === 'warning'
        ? 'border-warning/40 bg-warning/[0.04]'
        : 'border-border';
  const Icon = hint.tone === 'info' ? Info : AlertTriangle;
  const iconTone = hint.tone === 'error' ? 'text-destructive' : hint.tone === 'warning' ? 'text-warning' : 'text-muted-foreground';
  return (
    <div className={cn('flex items-start gap-2 rounded-md border px-3 py-2', tone)} data-testid={`first-event-hint-${hint.id}`}>
      <Icon className={cn('w-3.5 h-3.5 mt-px shrink-0', iconTone)} strokeWidth={1.5} />
      <div className="text-[11px] leading-relaxed min-w-0">
        <div className="text-foreground font-medium">
          {hint.title}
          {hint.hecCode !== undefined && <span className="ml-1.5 font-mono text-[10.5px] text-muted-foreground">code {hint.hecCode}</span>}
        </div>
        <div className="text-muted-foreground">{hint.detail}</div>
        {hint.parserLink && parserHref && (
          <Link to={parserHref} className="text-primary hover:underline" data-testid="first-event-parser-link">
            Build the parser
          </Link>
        )}
      </div>
    </div>
  );
}

export function FirstEventPanel({
  logSourceId,
  credentialId,
  issuedAt,
  sourceSlugs,
  sourceName,
  parserHref,
  searchField = 'metadata.log_source',
  autoParse = false,
  tokenless = false,
  protocol,
  pullSourceConfigId,
  initialSamples,
  onReviewParser,
  onFinishToSearch,
  onSearchableChange,
  onForgeReadyChange,
}: {
  logSourceId: string;
  credentialId: string;
  /** When the token was issued (browser clock, ISO). */
  issuedAt: string;
  sourceSlugs: string[];
  /** Human-readable display name for agent bundle metadata. */
  sourceName?: string;
  /** Where "Build the parser" goes when events arrive unparsed. */
  parserHref?: string;
  /** The field Search scopes a source by (`metadata.log_source` on OCSF). */
  searchField?: string;
  /** When true (Add source Connect step), previews incoming raw logs and runs ocsf-forge automatically. */
  autoParse?: boolean;
  /** For transports without a push token (Syslog, Vector native, Cloud pull). */
  tokenless?: boolean;
  /** Optional wizard transport protocol for tailored troubleshooting copy. */
  protocol?: string;
  /** Bound Cloud Pull source configuration ID — enables non-destructive peek-and-forge. */
  pullSourceConfigId?: string;
  /** Pre-peeked samples captured during Step 3 pull setup (runs ocsf-forge immediately). */
  initialSamples?: string[];
  /** Opens Step 5 Parse preloaded with captured samples and synthesized VRL. */
  onReviewParser?: (handoff: FirstEventAutoParseHandoff) => void;
  /** Navigates straight into Search to inspect the newly parsed events. */
  onFinishToSearch?: (searchHref: string) => void;
  /** Notifies parent when first events become searchable (so outer wizard avoids duplicating actions). */
  onSearchableChange?: (searchable: boolean) => void;
  /** Notifies parent when auto-parse has a draft or live parser (e.g. from pre-peeked Cloud Pull samples). */
  onForgeReadyChange?: (ready: boolean) => void;
}) {
  const queryClient = useQueryClient();
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const { toast } = useToast();
  const canUseParserAi = capabilities.melod && hasPermission('melod:parser');
  const canSearch = hasPermission('search:execute');
  const canViewParsers = hasPermission('parsers:view');
  const isOcsf = useIsOcsfOptional();

  const [now, setNow] = useState(() => Date.now());
  const [waitFrom, setWaitFrom] = useState(() => new Date(issuedAt).getTime());
  const timedOut = now - waitFrom > MAX_WAIT_MS;

  const { data: detail, error, refetch } = useQuery({
    queryKey: connectDetailQueryKey(logSourceId),
    queryFn: () => api.logSourceConnect.getStatus(logSourceId),
    refetchInterval: (query) =>
      firstEventFacts(query.state.data, credentialId, issuedAt).state === 'searchable' || timedOut ? false : FIRST_EVENT_POLL_MS,
    refetchIntervalInBackground: true,
    retry: 1,
  });
  const facts = useMemo(() => (detail ? firstEventFacts(detail, credentialId, issuedAt) : undefined), [detail, credentialId, issuedAt]);
  const searchable = facts?.state === 'searchable';

  useEffect(() => {
    onSearchableChange?.(searchable);
    return () => onSearchableChange?.(false);
  }, [onSearchableChange, searchable]);

  // Auto-parse state (only activated when `autoParse` is true)
  const [autoParseEnabled, setAutoParseEnabled] = useState(true);
  const [forgePhase, setForgePhase] = useState<'idle' | 'fetching' | 'synthesizing' | 'done' | 'error'>('idle');
  const [aiUpgrading, setAiUpgrading] = useState(false);
  const [forgeStartedAt, setForgeStartedAt] = useState<string | null>(null);
  const [forgeCompletedAt, setForgeCompletedAt] = useState<string | null>(null);
  const [forgeError, setForgeError] = useState<string | null>(null);
  const [aiFallbackNotice, setAiFallbackNotice] = useState<string | null>(null);
  const [forgeStatus, setForgeStatus] = useState<ForgeStatusResponse | null>(null);
  const [usedAiMode, setUsedAiMode] = useState<boolean | null>(null);
  const [capturedSamples, setCapturedSamples] = useState<string[]>([]);
  const [synthResult, setSynthResult] = useState<ForgeSynthResponse | null>(null);
  const [promoteResult, setPromoteResult] = useState<ForgePromoteResponse | null>(null);
  const [promoting, setPromoting] = useState(false);
  const [promotedAt, setPromotedAt] = useState<string | null>(null);
  const [agentSheetOpen, setAgentSheetOpen] = useState(false);
  const [backparseAllHistorical, setBackparseAllHistorical] = useState(false);
  const [slowBackparseJob, setSlowBackparseJob] = useState<BackparseJobSnapshot | null>(null);
  const [startingSlowBackparse, setStartingSlowBackparse] = useState(false);
  const [cancellingSlowBackparse, setCancellingSlowBackparse] = useState(false);

  const mountedRef = useRef(true);
  const unmountAbortRef = useRef<AbortController | null>(null);
  useEffect(() => {
    mountedRef.current = true;
    const ctrl = new AbortController();
    unmountAbortRef.current = ctrl;
    return () => {
      mountedRef.current = false;
      ctrl.abort();
    };
  }, []);
  const autoTriggeredRef = useRef(false);
  const runIdRef = useRef(0);
  const manualPromotedRunRef = useRef<number | null>(null);

  const forgeRunning = forgePhase === 'fetching' || forgePhase === 'synthesizing';
  const isParserLive = Boolean(promoteResult?.promoted || synthResult?.promoted);
  const forgeReady = Boolean(autoParse && (synthResult !== null || isParserLive));

  useEffect(() => {
    onForgeReadyChange?.(forgeReady);
    return () => onForgeReadyChange?.(false);
  }, [forgeReady, onForgeReadyChange]);

  // Tick the elapsed clocks while waiting or forging (never freeze while forging even if initial waitFrom > 30m).
  useEffect(() => {
    if (!forgeRunning && (searchable || timedOut)) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [forgeRunning, searchable, timedOut]);

  const isCloudPull = isCloudPullProtocol(protocol) || Boolean(pullSourceConfigId);

  const baseSteps = useMemo(() => {
    const raw = firstEventSteps(issuedAt, facts, now);
    if (!tokenless && !isCloudPull) return raw;
    return raw.map((s) => {
      if (s.key === 'issued') {
        return { ...s, label: isCloudPull ? 'Cloud pull active' : 'Source ready' };
      }
      if (s.key === 'received' && isCloudPull) {
        return { ...s, label: 'First pulled batch accepted by spool' };
      }
      return s;
    });
  }, [issuedAt, facts, now, tokenless, isCloudPull]);

  const firstSource = canonicalSourceSlug(detail?.route_key ?? sourceSlugs[0] ?? '');
  const searchQuery = firstSource ? nplFieldEquals(searchField, firstSource) : '';
  const searchHref = searchQuery ? `/search#q=${encodeURIComponent(searchQuery)}` : '/search';

  const runAutoParse = useCallback(async (force = false, overrideSamples?: string[]) => {
    if (!autoParse || !firstSource || !logSourceId) return;
    const myRun = ++runIdRef.current;
    autoTriggeredRef.current = true;

    const startedIso = new Date().toISOString();
    manualPromotedRunRef.current = null;
    setForgeStartedAt(startedIso);
    setForgeCompletedAt(null);
    setForgeError(null);
    setAiFallbackNotice(null);
    setAiUpgrading(false);
    setSynthResult(null);
    setPromoteResult(null);
    setSlowBackparseJob(null);
    setForgePhase('fetching');
    setNow(Date.now());

    try {
      let samples: string[] = [];
      let boundedStratified: string[] = [];
      if (isOcsf && canViewParsers && typeof api.parsersForge?.samples === 'function') {
        try {
          const liveShapes = await fetchForgeLiveSamples(
            {
              source_type: firstSource,
              log_source_id: logSourceId,
              mode: 'all',
              limit: FORGE_LIVE_SAMPLES_LIMIT,
            },
            { signal: unmountAbortRef.current?.signal },
          );
          if (!mountedRef.current || runIdRef.current !== myRun) return;
          if (liveShapes && Array.isArray(liveShapes.samples) && liveShapes.samples.length > 0) {
            boundedStratified = boundEtchSamples(liveShapes.samples, {
              maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
              maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
              maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
            });
          }
        } catch (err) {
          if (!mountedRef.current || runIdRef.current !== myRun || isAbortError(err)) return;
          // Fall through gracefully to overrideSamples or raw search fallback below.
        }
      }

      if (overrideSamples && overrideSamples.length > 0) {
        const cleanedOverride = overrideSamples.filter((s) => s.trim().length > 0);
        if (boundedStratified.length > 0) {
          samples = mergeEtchSampleBatches({
            problemSamples: cleanedOverride,
            matchedSamples: [],
            stratifiedSamples: boundedStratified,
            maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
            maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
            maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
          });
        } else {
          const boundedOverride = boundEtchSamples(cleanedOverride, {
            maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
            maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
            maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
          });
          samples = selectDiverseSamples(boundedOverride, AUTO_PARSE_SAMPLE_LIMIT);
        }
      } else if (boundedStratified.length > 0) {
        samples = boundedStratified;
      } else {
        if (!canSearch) {
          setForgePhase('error');
          setForgeError('Missing search:execute permission to pull indexed events for auto-parse.');
          return;
        }
        const end = new Date();
        const start = new Date(end.getTime() - 24 * 60 * 60 * 1000);
        const searchRes = await api.search({
          query: `${nplFieldEquals(searchField, firstSource)} | fields ${FORGE_SAMPLE_FIELDS}`,
          time_range: { start: start.toISOString(), end: end.toISOString() },
          limit: AUTO_PARSE_FETCH_LIMIT,
          skip_field_stats: true,
          skip_histogram: true,
        });
        if (!mountedRef.current || runIdRef.current !== myRun) return;

        const rawPool = (searchRes.results ?? [])
          .map((row) => rawEventSample(row as Record<string, unknown>))
          .filter((s) => s.trim().length > 0);
        const boundedRaw = boundEtchSamples(rawPool, {
          maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
          maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
          maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
        });
        samples = selectDiverseSamples(boundedRaw, AUTO_PARSE_SAMPLE_LIMIT);
      }

      if (samples.length === 0) {
        setForgePhase('error');
        setForgeError('No raw events indexed yet. Wait a moment and click Re-run auto-parse.');
        return;
      }
      setCapturedSamples(samples);

      // If the source already has a published parser (e.g. repository import), skip automatic
      // re-forging unless the operator explicitly clicked the Auto-parse / Re-run button.
      if (!force && !overrideSamples?.length && facts && !facts.unparsed) {
        setForgeCompletedAt(new Date().toISOString());
        setForgePhase('done');
        return;
      }

      setForgePhase('synthesizing');
      let status: ForgeStatusResponse | null = null;
      try {
        status = await api.parsersForge.status();
      } catch {
        status = null;
      }
      if (!mountedRef.current || runIdRef.current !== myRun) return;
      setForgeStatus(status);

      const summary = status
        ? formatForgeProviderSummary(status)
        : { modeLabel: 'Offline deterministic', detail: 'deterministic', isOffline: true };
      const aiActive = !summary.isOffline && canUseParserAi;
      setUsedAiMode(aiActive);

      let effectiveAiMode = aiActive;
      let res: ForgeSynthResponse;
      if (aiActive) {
        // Stage 1: instant (<1s) deterministic 5-Gate preview so the operator sees
        // gate results, coverage, and canonical OCSF parsed output immediately.
        let offlinePreview: ForgeSynthResponse | null = null;
        try {
          offlinePreview = await api.parsersForge.synth(
            {
              samples,
              source_hint: firstSource,
              log_source_id: logSourceId,
              promote: false,
              provider: 'offline',
            },
            { signal: unmountAbortRef.current?.signal },
          );
          if (!mountedRef.current || runIdRef.current !== myRun) return;
          setSynthResult(offlinePreview);
        } catch {
          if (!mountedRef.current || runIdRef.current !== myRun) return;
        }

        if (shouldSkipAutoPivtUpgrade(offlinePreview)) {
          // Fast path: deterministic offline already passed 5/5 gates with >=90%
          // (<=30% unmapped) or >=95% coverage — skip automatic LLM spend/latency
          // and auto-promote immediately, leaving optional "Refine with pivt" available.
          res = offlinePreview!;
          const pct = `${(res.verification.entity_coverage_score * 100).toFixed(1)}%`;
          setUsedAiMode(false);
          setAiFallbackNotice(
            `Deterministic offline parser hit ${pct} coverage (5/5 gates). Skipped automatic pivt run. Click "Refine with pivt" if you want pivt to inspect remaining fields.`,
          );
        } else {
          // Stage 2: upgrade in place via live pivt synthesis while keeping the
          // verified deterministic preview visible and interactive.
          setAiUpgrading(true);
          try {
            res = await api.parsersForge.synth(
              {
                samples,
                source_hint: firstSource,
                log_source_id: logSourceId,
                promote: false,
              },
              { signal: unmountAbortRef.current?.signal },
            );
          } catch (aiErr) {
            if (!mountedRef.current || runIdRef.current !== myRun) return;
            setAiUpgrading(false);
            const detailMsg = aiErr instanceof Error ? aiErr.message : 'request failed';
            const isTimeout = /timeout|timed out|abort/i.test(detailMsg);
            effectiveAiMode = false;
            setUsedAiMode(false);
            if (offlinePreview) {
              setAiFallbackNotice(
                isTimeout
                  ? `pivt synthesis timed out (${detailMsg}). Keeping deterministic offline draft.`
                  : `pivt synthesis error (${detailMsg}). Keeping deterministic offline draft.`,
              );
              res = offlinePreview;
            } else {
              setAiFallbackNotice(
                isTimeout
                  ? `pivt synthesis timed out (${detailMsg}). Generated deterministic offline draft instead.`
                  : `pivt synthesis error (${detailMsg}). Generated deterministic offline draft instead.`,
              );
              res = await api.parsersForge.synth(
                {
                  samples,
                  source_hint: firstSource,
                  log_source_id: logSourceId,
                  promote: false,
                  provider: 'offline',
                },
                { signal: unmountAbortRef.current?.signal },
              );
            }
          }
          if (!mountedRef.current || runIdRef.current !== myRun) return;
          setAiUpgrading(false);

          // If the operator already promoted the instant offline preview while pivt was
          // still running, do not clobber their live parser.
          if (manualPromotedRunRef.current === myRun) {
            setForgeCompletedAt(new Date().toISOString());
            setForgePhase('done');
            return;
          }

          // Never regress a passing or higher-coverage offline preview into a weaker LLM draft.
          // Note: `effectiveAiMode` stays true when Stage 2 completed cleanly so the winning
          // verified offline parser still auto-promotes in Enterprise mode.
          if (effectiveAiMode) {
            const selection = selectBestForgeDraft(offlinePreview, res);
            if (selection.keptOffline) {
              setUsedAiMode(false);
              setAiFallbackNotice(selection.notice);
              res = selection.winner;
            }
          }
        }
      } else {
        res = await api.parsersForge.synth(
          {
            samples,
            source_hint: firstSource,
            log_source_id: logSourceId,
            promote: false,
            provider: 'offline',
          },
          { signal: unmountAbortRef.current?.signal },
        );
      }
      if (!mountedRef.current || runIdRef.current !== myRun) return;

      const completedIso = new Date().toISOString();
      setSynthResult(res);
      setForgeCompletedAt(completedIso);
      setForgePhase('done');

      if (res.promoted) {
        setPromotedAt(completedIso);
        if (res.backparse?.slow_job) {
          setSlowBackparseJob(res.backparse.slow_job);
        }
        void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
        void queryClient.invalidateQueries({ queryKey: connectDetailQueryKey(logSourceId) });
        void queryClient.invalidateQueries({ queryKey: ['add-data', 'log-sources'] });
        toast({
          title: `Parser live: ${res.parser_name}`,
          description: formatPromoteToastDescription(
            res.ocsf_version,
            res.backparse,
          ),
        });
      } else if (effectiveAiMode && res.verification.passed) {
        setPromoting(true);
        try {
          const promotedRes = await api.parsersForge.promote({
            yaml: res.parser_yaml,
            source_hint: firstSource,
            log_source_id: logSourceId,
            samples,
            change_reason: 'connect auto-parse',
            backparse_recent: true,
          });
          if (!mountedRef.current || runIdRef.current !== myRun) return;
          setPromoteResult(promotedRes);
          if (promotedRes.backparse?.slow_job) {
            setSlowBackparseJob(promotedRes.backparse.slow_job);
          }
          if (promotedRes.promoted) {
            setPromotedAt(new Date().toISOString());
            void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
            void queryClient.invalidateQueries({ queryKey: connectDetailQueryKey(logSourceId) });
            void queryClient.invalidateQueries({ queryKey: ['add-data', 'log-sources'] });
            toast({
              title: `Parser live: ${promotedRes.parser_name}`,
              description: formatPromoteToastDescription(
                promotedRes.ocsf_version ?? res.ocsf_version,
                promotedRes.backparse,
              ),
            });
          }
        } catch (promoErr) {
          if (!mountedRef.current || runIdRef.current !== myRun) return;
          const msg = promoErr instanceof Error ? promoErr.message : 'Auto-promotion failed';
          toast({ title: 'Draft ready, auto-promote failed', description: msg, variant: 'destructive' });
        } finally {
          if (mountedRef.current && runIdRef.current === myRun) setPromoting(false);
        }
      }
    } catch (err) {
      if (!mountedRef.current || runIdRef.current !== myRun) return;
      const msg = err instanceof Error ? err.message : 'Auto-parse failed';
      setAiUpgrading(false);
      setForgePhase('error');
      setForgeError(msg);
    }
  }, [autoParse, canSearch, canUseParserAi, canViewParsers, facts, firstSource, isOcsf, logSourceId, queryClient, searchField, toast]);

  // Non-destructive peek-and-forge for Cloud Pull sources: grabs live samples
  // straight from the queue/subscription via `test-pull` and immediately feeds
  // them into ocsf-forge without waiting for or draining the worker loop.
  const [peekingPull, setPeekingPull] = useState(false);
  const runPullPeekAutoParse = useCallback(async () => {
    if (!pullSourceConfigId || peekingPull || forgeRunning || promoting) return;
    setPeekingPull(true);
    setForgeError(null);
    try {
      const res = await api.testPullSource({
        source_config_id: pullSourceConfigId,
        max_samples: 12,
      });
      if (!mountedRef.current) return;
      if (!res.ok) {
        setForgePhase('error');
        setForgeError(res.error || res.summary || 'Cloud pull peek failed.');
        return;
      }
      if (res.samples.length === 0) {
        toast({
          title: 'Connected, queue is currently empty',
          description: res.hint || 'Publish a test event to the queue/subscription and try again.',
        });
        return;
      }
      await runAutoParse(true, res.samples);
    } catch (err) {
      if (!mountedRef.current) return;
      setForgePhase('error');
      setForgeError(err instanceof Error ? err.message : 'Cloud pull peek failed.');
    } finally {
      if (mountedRef.current) setPeekingPull(false);
    }
  }, [forgeRunning, peekingPull, promoting, pullSourceConfigId, runAutoParse, toast]);

  // Trigger automatically once events become searchable — or immediately when
  // pre-peeked Cloud Pull samples were already captured in Step 3.
  useEffect(() => {
    if (!autoParse || !autoParseEnabled || autoTriggeredRef.current || forgePhase !== 'idle') {
      return;
    }
    if (searchable && canSearch) {
      void runAutoParse();
    } else if (initialSamples && initialSamples.length > 0 && firstSource && logSourceId) {
      void runAutoParse(true, initialSamples);
    }
  }, [autoParse, autoParseEnabled, canSearch, firstSource, forgePhase, initialSamples, logSourceId, runAutoParse, searchable]);

  const handlePromoteDraft = useCallback(async () => {
    if (!synthResult || promoting || !firstSource) return;
    setPromoting(true);
    try {
      const res = await api.parsersForge.promote({
        yaml: synthResult.parser_yaml,
        source_hint: firstSource,
        log_source_id: logSourceId,
        samples: capturedSamples.length > 0 ? capturedSamples : undefined,
        change_reason: 'connect promote draft',
        backparse_recent: true,
        backparse_all_historical: backparseAllHistorical,
      });
      if (!mountedRef.current) return;
      setPromoteResult(res);
      if (res.backparse?.slow_job) {
        setSlowBackparseJob(res.backparse.slow_job);
      }
      if (res.promoted) {
        manualPromotedRunRef.current = runIdRef.current;
        setPromotedAt(new Date().toISOString());
        void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
        void queryClient.invalidateQueries({ queryKey: connectDetailQueryKey(logSourceId) });
        void queryClient.invalidateQueries({ queryKey: ['add-data', 'log-sources'] });
        toast({
          title: `Parser live: ${res.parser_name}`,
          description: formatPromoteToastDescription(
            res.ocsf_version ?? synthResult.ocsf_version,
            res.backparse,
          ),
        });
      } else {
        toast({
          title: 'Promotion blocked by 5-Gate check',
          description: res.rejection_reason || 'Review diagnostics or finish in the VRL editor.',
          variant: 'destructive',
        });
      }
    } catch (err) {
      if (!mountedRef.current) return;
      const msg = err instanceof Error ? err.message : 'Promote failed';
      toast({ title: 'Promote draft failed', description: msg, variant: 'destructive' });
    } finally {
      if (mountedRef.current) setPromoting(false);
    }
  }, [backparseAllHistorical, capturedSamples, firstSource, logSourceId, promoting, queryClient, synthResult, toast]);

  const handleRefineWithPivt = useCallback(async () => {
    if (!synthResult || !firstSource || capturedSamples.length === 0 || aiUpgrading || promoting) return;
    const baseline = synthResult;
    const myRun = ++runIdRef.current;
    setAiUpgrading(true);
    setAiFallbackNotice(null);
    setForgeError(null);
    try {
      const aiRes = await api.parsersForge.synth(
        {
          samples: capturedSamples,
          source_hint: firstSource,
          log_source_id: logSourceId,
          promote: false,
        },
        { signal: unmountAbortRef.current?.signal },
      );
      if (!mountedRef.current || runIdRef.current !== myRun) return;
      const selection = selectBestForgeDraft(baseline, aiRes);
      if (selection.keptOffline) {
        setUsedAiMode(false);
        setAiFallbackNotice(selection.notice);
        return;
      }
      setSynthResult(aiRes);
      setUsedAiMode(true);
      setForgeCompletedAt(new Date().toISOString());
      if (aiRes.verification.passed) {
        setPromoting(true);
        try {
          const promotedRes = await api.parsersForge.promote({
            yaml: aiRes.parser_yaml,
            source_hint: firstSource,
            log_source_id: logSourceId,
            samples: capturedSamples,
            change_reason: 'connect pivt refine',
            backparse_recent: true,
            backparse_all_historical: backparseAllHistorical || undefined,
          });
          if (!mountedRef.current || runIdRef.current !== myRun) return;
          setPromoteResult(promotedRes);
          if (promotedRes.backparse?.slow_job) {
            setSlowBackparseJob(promotedRes.backparse.slow_job);
          }
          if (promotedRes.promoted) {
            setPromotedAt(new Date().toISOString());
            void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
            void queryClient.invalidateQueries({ queryKey: connectDetailQueryKey(logSourceId) });
            void queryClient.invalidateQueries({ queryKey: ['add-data', 'log-sources'] });
            toast({
              title: `Parser refined with pivt: ${promotedRes.parser_name}`,
              description: formatPromoteToastDescription(
                promotedRes.ocsf_version ?? aiRes.ocsf_version,
                promotedRes.backparse,
              ),
            });
          }
        } finally {
          if (mountedRef.current && runIdRef.current === myRun) setPromoting(false);
        }
      }
    } catch (err) {
      if (!mountedRef.current || runIdRef.current !== myRun) return;
      const detailMsg = err instanceof Error ? err.message : 'request failed';
      setSynthResult(baseline);
      setUsedAiMode(false);
      setAiFallbackNotice(`pivt refinement error (${detailMsg}). Keeping deterministic offline parser.`);
    } finally {
      if (mountedRef.current && runIdRef.current === myRun) setAiUpgrading(false);
    }
  }, [aiUpgrading, backparseAllHistorical, capturedSamples, firstSource, logSourceId, promoting, queryClient, synthResult, toast]);

  const slowJobActive = isBackparseJobActive(slowBackparseJob?.status);

  useEffect(() => {
    if (!isParserLive || !slowJobActive || !logSourceId) return;
    let cancelled = false;
    let inFlight = false;

    const poll = async () => {
      if (inFlight || cancelled) return;
      inFlight = true;
      try {
        const snap = await api.logSourceBackparse.getStatus(logSourceId);
        if (!cancelled && mountedRef.current) {
          setSlowBackparseJob(snap);
        }
      } catch {
        // Ignore transient polling failures; next tick retries while job is active.
      } finally {
        inFlight = false;
      }
    };

    const intervalId = window.setInterval(() => {
      void poll();
    }, 3000);

    return () => {
      cancelled = true;
      window.clearInterval(intervalId);
    };
  }, [isParserLive, logSourceId, slowJobActive]);

  const handleStartSlowBackparse = useCallback(async () => {
    if (!logSourceId || startingSlowBackparse) return;
    setStartingSlowBackparse(true);
    try {
      const snap = await api.logSourceBackparse.start(logSourceId);
      if (!mountedRef.current) return;
      setSlowBackparseJob(snap);
      void queryClient.invalidateQueries({ queryKey: logSourceBackparseQueryKey(logSourceId) });
      toast({
        title: 'Historical back-parse queued',
        description: 'Running in a throttled slow lane without impacting live ingest.',
      });
    } catch (err) {
      if (!mountedRef.current) return;
      const msg = err instanceof Error ? err.message : 'Request failed';
      toast({
        title: 'Could not start historical back-parse',
        description: msg,
        variant: 'destructive',
      });
    } finally {
      if (mountedRef.current) setStartingSlowBackparse(false);
    }
  }, [logSourceId, queryClient, startingSlowBackparse, toast]);

  const handleCancelSlowBackparse = useCallback(async () => {
    if (!logSourceId || cancellingSlowBackparse) return;
    setCancellingSlowBackparse(true);
    try {
      const snap = await api.logSourceBackparse.cancel(logSourceId);
      if (!mountedRef.current) return;
      setSlowBackparseJob(snap);
      void queryClient.invalidateQueries({ queryKey: logSourceBackparseQueryKey(logSourceId) });
      toast({
        title: 'Historical back-parse cancelled',
        description: `${snap.rows_reparsed.toLocaleString()} events already back-parsed remain parsed.`,
      });
    } catch (err) {
      if (!mountedRef.current) return;
      const msg = err instanceof Error ? err.message : 'Request failed';
      toast({
        title: 'Could not cancel historical back-parse',
        description: msg,
        variant: 'destructive',
      });
    } finally {
      if (mountedRef.current) setCancellingSlowBackparse(false);
    }
  }, [cancellingSlowBackparse, logSourceId, queryClient, toast]);

  const handleReviewParser = useCallback(() => {
    if (!onReviewParser) return;
    const vrlCode = promoteResult?.vrl_code || synthResult?.vrl_code || synthResult?.parser_vrl || '';
    onReviewParser({
      samples: capturedSamples,
      vrl: vrlCode,
      forgeResult: synthResult,
    });
  }, [capturedSamples, onReviewParser, promoteResult?.vrl_code, synthResult]);

  const allHints = useMemo(
    () => troubleshootingHints(facts, now - new Date(issuedAt).getTime(), { tokenless, protocol }),
    [facts, now, issuedAt, tokenless, protocol],
  );
  // Suppress the passive "Events are arriving unparsed / Build the parser" card when auto-parse owns it.
  const hints = useMemo(
    () => (autoParse && (forgePhase !== 'idle' || isParserLive) ? allHints.filter((h) => h.id !== 'unparsed') : allHints),
    [allHints, autoParse, forgePhase, isParserLive],
  );

  const received = baseSteps[1];
  const activeVerification = promoteResult?.verification ?? synthResult?.verification ?? null;
  const activeOcsfVersion = promoteResult?.ocsf_version ?? synthResult?.ocsf_version ?? '1.10.0';
  const activeBackparse = promoteResult?.backparse ?? synthResult?.backparse ?? null;
  const recentBackparsedCount = backparsedRecentCount(activeBackparse);
  const olderUnparsedRows = activeBackparse?.older_unparsed_rows ?? 0;
  const olderUnparsedSegments = activeBackparse?.older_unparsed_segments ?? 0;
  const hasVisibleSlowJob = Boolean(slowBackparseJob && slowBackparseJob.status !== 'idle');
  const showBackparseStrip = isParserLive && (hasVisibleSlowJob || olderUnparsedRows > 0);
  const providerSummary = forgeStatus ? formatForgeProviderSummary(forgeStatus) : null;
  const isDeterministicNoAi = usedAiMode === false;

  const showAutoParseRows = autoParse && (facts?.unparsed || synthResult !== null || forgeRunning || forgePhase === 'error');
  const row4State: 'done' | 'active' | 'pending' | 'warn' = forgeRunning
    ? 'active'
    : forgePhase === 'error'
      ? 'warn'
      : synthResult
        ? activeVerification?.passed
          ? 'done'
          : 'warn'
        : 'pending';
  const row5State: 'done' | 'active' | 'pending' = isParserLive ? 'done' : promoting ? 'active' : 'pending';
  const forgeStartMs = forgeStartedAt ? new Date(forgeStartedAt).getTime() : null;
  const forgeDoneMs = forgeCompletedAt ? new Date(forgeCompletedAt).getTime() : null;

  const headerPrefix = searchable ? 'Events arriving' : isCloudPull ? 'Pulled samples' : 'Events arriving';
  const headerTitle = isParserLive
    ? searchable
      ? 'Events arriving, parser live'
      : isCloudPull
        ? 'Cloud pull, parser live'
        : 'Events arriving, parser live'
    : aiUpgrading && synthResult
      ? `${headerPrefix}, instant preview ready`
      : forgeRunning
        ? `${headerPrefix}, auto-parsing with etch`
        : synthResult && isDeterministicNoAi
          ? `${headerPrefix}, deterministic draft ready`
          : synthResult
            ? `${headerPrefix}, parser draft ready`
            : searchable
              ? 'First event is searchable'
              : isCloudPull
                ? 'Waiting for the first pulled event'
                : 'Waiting for the first event';

  const previewSourceLabel = synthResult
    ? aiUpgrading
      ? 'deterministic preview (upgrading with pivt)'
      : isDeterministicNoAi
        ? 'deterministic offline'
        : 'pivt'
    : undefined;
  const actionsLockedByAi = aiUpgrading || (forgeRunning && usedAiMode === true && !isParserLive);
  const canRefineWithPivt = Boolean(
    autoParse &&
      canUseParserAi &&
      forgeStatus?.via_melod &&
      synthResult &&
      usedAiMode === false &&
      capturedSamples.length > 0,
  );
  const pivtBusyTip = 'pivt is still upgrading this parser. Wait for it to finish';

  return (
    <div className="rounded-md border border-border" data-testid="first-event-panel" role="region" aria-label="First event">
      <div className="flex flex-wrap items-center gap-2 px-3 min-h-8 py-1 border-b border-border">
        <Radio className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} />
        <span className="text-[12px] font-medium text-foreground">{headerTitle}</span>
        <span className="font-mono text-[10.5px] text-muted-foreground truncate">{sourceSlugs.join(', ')}</span>
        <span className="flex-1" />
        {autoParse && (
          <>
            <label className="inline-flex items-center gap-1.5 text-[10.5px] text-muted-foreground cursor-pointer select-none">
              <Checkbox
                checked={autoParseEnabled}
                onCheckedChange={(checked) => setAutoParseEnabled(checked === true)}
                aria-label="Auto-parse on arrival"
                data-testid="first-event-autoparse-toggle"
                className="size-3.5"
              />
              <span>Auto-parse</span>
            </label>
            {searchable ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-6 px-2 text-[10.5px] font-mono shadow-none"
                data-testid="first-event-autoparse-now"
                disabled={forgeRunning || promoting}
                onClick={() => void runAutoParse(true)}
              >
                <Hammer className="w-3 h-3" strokeWidth={1.5} />
                {forgeRunning ? 'Parsing…' : synthResult ? 'Re-run' : 'Auto-parse'}
              </Button>
            ) : pullSourceConfigId ? (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-6 px-2 text-[10.5px] font-mono shadow-none"
                data-testid="first-event-peek-forge"
                disabled={peekingPull || forgeRunning || promoting}
                onClick={() => void runPullPeekAutoParse()}
              >
                <Hammer className="w-3 h-3" strokeWidth={1.5} />
                {peekingPull ? 'Peeking…' : forgeRunning ? 'Parsing…' : synthResult ? 'Re-peek & parse' : 'Peek & auto-parse'}
              </Button>
            ) : null}
          </>
        )}
        {!searchable && !timedOut && (
          <span className="font-mono text-[10.5px] text-muted-foreground/70" title={`Polling every ${FIRST_EVENT_POLL_MS / 1000} s`}>
            live
          </span>
        )}
      </div>

      <ol className="px-3 py-2 space-y-1" data-testid="first-event-steps">
        {baseSteps.map((step) => (
          <li
            key={step.key}
            className="grid grid-cols-[16px_minmax(0,1fr)_auto_auto] items-center gap-2 h-6"
            data-testid={`first-event-step-${step.key}`}
            data-state={step.state}
          >
            <StepIcon step={step} />
            <span className={cn('text-[12px]', step.state === 'pending' ? 'text-muted-foreground' : 'text-foreground')}>
              {step.label}
            </span>
            <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">{step.at ? formatTimeUTC(step.at) : ''}</span>
            <span
              className={cn(
                'font-mono text-[10.5px] tabular-nums w-[88px] text-right',
                step.overTarget ? 'text-warning' : 'text-muted-foreground',
              )}
              title={
                step.key === 'received'
                  ? `Target: ≤ ${RECEIVED_TARGET_MS / 1000} s after the first send (sampled)`
                  : step.key === 'searchable'
                    ? `Target: ≤ ${SEARCHABLE_TARGET_MS / 60000} min after receipt`
                    : undefined
              }
            >
              {step.key === 'issued'
                ? ''
                : step.state === 'done'
                  ? step.elapsedMs === null
                    ? ''
                    : `+${formatElapsed(step.elapsedMs)}`
                  : step.state === 'active' && step.key === 'searchable' && received.at
                    ? formatElapsed(now - new Date(received.at).getTime())
                    : step.state === 'active'
                      ? formatElapsed(now - new Date(issuedAt).getTime())
                      : ''}
            </span>
          </li>
        ))}

        {showAutoParseRows && (
          <>
            <li
              className="grid grid-cols-[16px_minmax(0,1fr)_auto_auto] items-center gap-2 h-6"
              data-testid="first-event-step-autoparse"
              data-state={row4State}
            >
              <RowStatusIcon state={row4State} />
              <div className="flex items-center gap-2 min-w-0">
                <span className={cn('text-[12px] truncate', row4State === 'pending' ? 'text-muted-foreground' : 'text-foreground')}>
                  Auto-parsing with etch
                </span>
                {forgeRunning && !aiUpgrading && !synthResult ? (
                  <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground truncate">
                    <span className="truncate">
                      Deterministic offline, running 5-Gate check…
                    </span>
                  </span>
                ) : usedAiMode === false && !aiUpgrading ? (
                  <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground truncate">
                    <span className="truncate">
                      Deterministic offline ({activeVerification?.passed ? '5-Gate verified' : 'no AI'})
                    </span>
                  </span>
                ) : providerSummary ? (
                  <MetaRow className="gap-x-2 text-[11px] truncate">
                    <span className="inline-flex items-center gap-1">
                      {!providerSummary.isOffline && (
                        <PivtIcon
                          className={cn(
                            'w-3 h-3 shrink-0 text-primary',
                            forgeRunning && 'animate-spin',
                          )}
                        />
                      )}
                      <span>{providerSummary.modeLabel}</span>
                    </span>
                    <span className="truncate">{providerSummary.detail}</span>
                  </MetaRow>
                ) : null}
              </div>
              <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
                {forgeCompletedAt ? formatTimeUTC(forgeCompletedAt) : ''}
              </span>
              <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums w-[88px] text-right">
                {forgeRunning && forgeStartMs !== null
                  ? formatElapsed(Math.max(0, now - forgeStartMs))
                  : forgeStartMs !== null && forgeDoneMs !== null
                    ? `+${formatElapsed(Math.max(0, forgeDoneMs - forgeStartMs))}`
                    : ''}
              </span>
            </li>

            <li
              className="grid grid-cols-[16px_minmax(0,1fr)_auto_auto] items-center gap-2 h-6"
              data-testid="first-event-step-live"
              data-state={row5State}
            >
              <RowStatusIcon state={row5State} />
              <div className="flex items-center gap-2 min-w-0">
                <span className={cn('text-[12px] truncate', isParserLive ? 'text-foreground font-medium' : 'text-muted-foreground')}>
                  Parser live
                </span>
                {isParserLive && (
                  <MetaRow
                    className="gap-x-3 text-[10.5px] text-success tabular-nums truncate"
                    data-testid="first-event-live-meta"
                  >
                    <span className="font-mono">
                      <Term id="ocsf">OCSF</Term> {activeOcsfVersion}
                    </span>
                    {recentBackparsedCount > 0 && (
                      <span data-testid="first-event-backparsed-count">
                        back-parsed {recentBackparsedCount.toLocaleString()} recent
                      </span>
                    )}
                  </MetaRow>
                )}
              </div>
              <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
                {promotedAt ? formatTimeUTC(promotedAt) : ''}
              </span>
              <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums w-[88px] text-right" />
            </li>
          </>
        )}
      </ol>

      {facts && facts.events24h > 0 && (
        <MetaRow className="gap-x-3 px-3 pb-2 text-[11px]" data-testid="first-event-counts">
          <span>
            Source <span className="font-mono text-foreground/80 tabular-nums">{facts.events24h.toLocaleString()}</span> events 24h
          </span>
          {isParserLive ? (
            <span className="text-success">parsed (OCSF {activeOcsfVersion})</span>
          ) : facts.unparsed ? (
            <span className="text-warning"><Term id="raw-passthrough">not parsed</Term></span>
          ) : null}
        </MetaRow>
      )}

      {/* Auto-parse verification strip, live sample preview, notices, and next-step actions */}
      {(hints.length > 0 || error || timedOut || searchable || forgeError || synthResult || (autoParse && capturedSamples.length > 0)) && (
        <div className="px-3 pb-3 space-y-2">
          {hints.map((hint) => (
            <HintRow key={hint.id} hint={hint} parserHref={parserHref} />
          ))}
          {error && (
            <div className="text-[11px] text-muted-foreground" role="status">
              Activity is unavailable right now; retrying.
            </div>
          )}
          {timedOut && !searchable && (
            <div className="flex items-center gap-2 text-[11px] text-muted-foreground" role="status">
              Stopped checking after 30 minutes.
              <button
                type="button"
                className="h-6 px-2 rounded border border-border text-[11px] text-foreground hover:bg-accent"
                onClick={() => {
                  setWaitFrom(Date.now());
                  setNow(Date.now());
                  void refetch();
                }}
              >
                Keep waiting
              </button>
            </div>
          )}

          {forgeError && (
            <div
              role="alert"
              data-testid="first-event-forge-error"
              className="flex items-center gap-2 rounded-md border border-destructive/40 bg-destructive/[0.04] px-3 py-2 text-[11px] text-destructive"
            >
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} />
              <span className="flex-1 min-w-0">{forgeError}</span>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-6 px-2 text-[10.5px] font-mono text-foreground"
                onClick={() => void (!searchable && pullSourceConfigId ? runPullPeekAutoParse() : runAutoParse(true))}
              >
                Retry
              </Button>
            </div>
          )}

          {forgeRunning && !synthResult && (
            <div className="pt-1 border-t border-border/60">
              <div
                className="rounded-md border border-border bg-background/60 p-2.5 space-y-2"
                data-testid="first-event-verification-pending"
              >
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="inline-flex items-center gap-1 text-[11px] font-medium px-1.5 py-0.5 rounded border bg-primary/10 text-primary border-primary/25">
                    <LoadingIcon variant="parse" className="w-2.5 h-2.5 shrink-0" strokeWidth={1.5} />
                    5-Gate check
                  </span>
                  {(['G1', 'G2', 'G3', 'G4', 'G5'] as const).map((g) => (
                    <span
                      key={g}
                      className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border font-mono text-[10px] tabular-nums bg-muted/40 text-muted-foreground border-border"
                    >
                      <Circle className="w-2.5 h-2.5 shrink-0" strokeWidth={1.5} />
                      {g}
                    </span>
                  ))}
                </div>
                <div className="text-[11px] text-muted-foreground">
                  Running deterministic offline 5-Gate check (G1 compile, G2 runtime, G3 OCSF 1.10, G4 linter, G5 coverage)…
                </div>
              </div>
            </div>
          )}

          {synthResult && (
            <div className="space-y-2 pt-1 border-t border-border/60">
              <div className="flex flex-wrap items-center gap-2.5 text-[11px]">
                <span className="font-mono font-semibold text-foreground">{synthResult.parser_name}</span>
                {aiUpgrading && !isParserLive && (
                  <span
                    data-testid="first-event-ai-upgrading-badge"
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-primary/30 bg-primary/10 text-primary text-[10.5px]"
                  >
                    <PivtIcon className="w-2.5 h-2.5 shrink-0 animate-spin" />
                    Instant preview, upgrading with pivt…
                  </span>
                )}
                {promoting && !isParserLive && (
                  <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-primary/30 bg-primary/10 text-primary text-[10.5px]">
                    <LoadingIcon variant="parse" className="w-2.5 h-2.5 shrink-0" strokeWidth={1.5} />
                    Promoting live…
                  </span>
                )}
                {!aiUpgrading && !promoting && isDeterministicNoAi && !isParserLive && (
                  <StatusText
                    data-testid="first-event-deterministic-badge"
                    tone="warning"
                  >
                    Deterministic draft (no AI)
                  </StatusText>
                )}
                {isParserLive && (
                  <StatusText
                    data-testid="first-event-promoted-badge"
                    tone="success"
                  >
                    Live (OCSF {activeOcsfVersion})
                  </StatusText>
                )}
                {!aiUpgrading && !promoting && !isParserLive && !isDeterministicNoAi && (
                  <StatusText tone="warning">
                    Draft (promotion gated)
                  </StatusText>
                )}
                <span className="text-muted-foreground">{synthResult.backend_used}</span>
              </div>

              {aiFallbackNotice && !forgeRunning && !promoting && (
                <div
                  role="status"
                  data-testid="first-event-ai-fallback-notice"
                  className={cn(
                    'flex items-start gap-2 rounded-md border px-3 py-2 text-[11px]',
                    isParserLive
                      ? 'border-success/35 bg-success/[0.04] text-success'
                      : 'border-warning/40 bg-warning/[0.04] text-warning',
                  )}
                >
                  {isParserLive ? (
                    <CheckCircle2 className="w-3.5 h-3.5 mt-0.5 shrink-0" strokeWidth={1.5} />
                  ) : (
                    <AlertTriangle className="w-3.5 h-3.5 mt-0.5 shrink-0" strokeWidth={1.5} />
                  )}
                  <span className="min-w-0 leading-snug">{aiFallbackNotice}</span>
                </div>
              )}

              {activeVerification && (
                <CompactVerificationBox
                  report={activeVerification}
                  backendUsed={synthResult.backend_used}
                  upgrading={aiUpgrading && !isParserLive}
                />
              )}
            </div>
          )}

          {/* Live incoming raw / auto-switching Parsed OCSF preview */}
          {autoParse && (capturedSamples.length > 0 || (activeVerification?.parsed_samples?.length ?? 0) > 0) && (
            <SamplePreviewCard
              rawSamples={capturedSamples}
              parsedSamples={activeVerification?.parsed_samples}
              sourceLabel={previewSourceLabel}
              testId="first-event-raw-preview"
            />
          )}

          {/* Historical slow-lane back-parse status / action strip (non-blocking) */}
          {showBackparseStrip && (
            slowBackparseJob && slowJobActive ? (
              <div
                role="status"
                data-testid="first-event-backparse-strip"
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-background/60 px-2.5 py-2"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <LoadingIcon variant="parse" className="w-3.5 h-3.5 text-primary shrink-0" strokeWidth={1.5} />
                  <MetaRow className="gap-x-3 text-[11px] text-foreground tabular-nums">
                    <span>Slow-lane back-parse running</span>
                    <span className="font-mono text-muted-foreground">
                      {slowBackparseJob.rows_reparsed.toLocaleString()} parsed
                    </span>
                    <span className="font-mono text-muted-foreground">
                      {slowBackparseJob.remaining_rows.toLocaleString()} remaining
                    </span>
                  </MetaRow>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-6 px-2 text-[10.5px] font-mono shadow-none shrink-0"
                  data-testid="first-event-cancel-slow-backparse-btn"
                  disabled={cancellingSlowBackparse}
                  onClick={() => void handleCancelSlowBackparse()}
                >
                  <X className="w-3 h-3" strokeWidth={1.5} />
                  {cancellingSlowBackparse ? 'Cancelling…' : 'Cancel'}
                </Button>
              </div>
            ) : slowBackparseJob?.status === 'completed' ? (
              <div
                role="status"
                data-testid="first-event-backparse-strip"
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-success/30 bg-success/[0.04] px-2.5 py-2"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <CheckCircle2 className="w-3.5 h-3.5 text-success shrink-0" strokeWidth={1.5} />
                  <MetaRow className="gap-x-3 text-[11px] text-success tabular-nums">
                    <span>Historical back-parse complete</span>
                    <span className="font-mono">
                      {slowBackparseJob.rows_reclassified.toLocaleString()} events parsed into OCSF
                    </span>
                  </MetaRow>
                </div>
              </div>
            ) : slowBackparseJob && (slowBackparseJob.status === 'cancelled' || slowBackparseJob.status === 'failed') ? (
              <div
                role="status"
                data-testid="first-event-backparse-strip"
                className={cn(
                  'flex flex-wrap items-center justify-between gap-2 rounded-md border px-2.5 py-2',
                  slowBackparseJob.status === 'failed'
                    ? 'border-warning/40 bg-warning/[0.04]'
                    : 'border-border bg-muted/30',
                )}
              >
                <div className="flex items-center gap-2 min-w-0">
                  <AlertTriangle
                    className={cn(
                      'w-3.5 h-3.5 shrink-0',
                      slowBackparseJob.status === 'failed' ? 'text-warning' : 'text-muted-foreground',
                    )}
                    strokeWidth={1.5}
                  />
                  {slowBackparseJob.status === 'failed' ? (
                    <MetaRow className="gap-x-3 text-[11px] text-warning">
                      <span>Historical back-parse failed</span>
                      {slowBackparseJob.error && <span className="font-mono">{slowBackparseJob.error}</span>}
                    </MetaRow>
                  ) : (
                    <MetaRow className="gap-x-3 text-[11px] text-muted-foreground tabular-nums">
                      <span>Historical back-parse cancelled</span>
                      <span className="font-mono">{slowBackparseJob.rows_reparsed.toLocaleString()} parsed</span>
                      <span className="font-mono">{slowBackparseJob.remaining_rows.toLocaleString()} remaining</span>
                    </MetaRow>
                  )}
                </div>
                {(slowBackparseJob.remaining_rows > 0 || slowBackparseJob.status === 'failed') && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-6 px-2 text-[10.5px] font-mono shadow-none shrink-0"
                    data-testid="first-event-start-slow-backparse-btn"
                    disabled={startingSlowBackparse}
                    onClick={() => void handleStartSlowBackparse()}
                  >
                    {startingSlowBackparse ? (
                      <LoadingIcon variant="parse" className="w-3 h-3" strokeWidth={1.5} />
                    ) : (
                      <History className="w-3 h-3" strokeWidth={1.5} />
                    )}
                    {startingSlowBackparse ? 'Starting…' : 'Retry slow lane'}
                  </Button>
                )}
              </div>
            ) : (
              <div
                role="status"
                data-testid="first-event-backparse-strip"
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-background/60 px-2.5 py-2"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <History className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} />
                  <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums truncate">
                    <strong className="text-foreground">{olderUnparsedRows.toLocaleString()}</strong> older unparsed event
                    {olderUnparsedRows === 1 ? '' : 's'} from earlier
                    {olderUnparsedSegments > 0 &&
                      ` (${olderUnparsedSegments.toLocaleString()} segment${olderUnparsedSegments === 1 ? '' : 's'})`}
                  </span>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-6 px-2 text-[10.5px] font-mono shadow-none shrink-0"
                  data-testid="first-event-start-slow-backparse-btn"
                  disabled={startingSlowBackparse}
                  onClick={() => void handleStartSlowBackparse()}
                >
                  {startingSlowBackparse ? (
                    <LoadingIcon variant="parse" className="w-3 h-3" strokeWidth={1.5} />
                  ) : (
                    <History className="w-3 h-3" strokeWidth={1.5} />
                  )}
                  {startingSlowBackparse ? 'Starting…' : 'Back-parse all (slow lane)'}
                </Button>
              </div>
            )
          )}

          {/* Action bar */}
          {(searchable || forgeReady) && (
            <div className="space-y-1.5 pt-0.5">
              <div className="flex flex-wrap items-center gap-2">
                {autoParse && synthResult && !isParserLive && (
                  <span
                    className={cn('inline-flex', actionsLockedByAi && 'cursor-not-allowed')}
                    title={
                      actionsLockedByAi
                        ? pivtBusyTip
                        : !activeVerification?.passed
                          ? 'All 5 OCSF verification gates must pass before promoting'
                          : 'Promote this verified parser live into spool'
                    }
                  >
                    <Button
                      type="button"
                      size="sm"
                      className="h-7 text-[11.5px] shadow-none"
                      data-testid="first-event-promote-btn"
                      disabled={!activeVerification?.passed || promoting || actionsLockedByAi}
                      onClick={() => void handlePromoteDraft()}
                    >
                      {promoting ? <LoadingIcon variant="parse" className="w-3.5 h-3.5" strokeWidth={1.5} /> : <Rocket className="w-3.5 h-3.5" strokeWidth={1.5} />}
                      {promoting ? 'Promoting…' : 'Promote draft'}
                    </Button>
                  </span>
                )}

                {autoParse && (onReviewParser || parserHref) && (
                  <span
                    className={cn('inline-flex', actionsLockedByAi && 'cursor-not-allowed')}
                    title={actionsLockedByAi ? pivtBusyTip : undefined}
                  >
                    {onReviewParser || actionsLockedByAi ? (
                      <Button
                        type="button"
                        variant={isParserLive ? 'outline' : 'secondary'}
                        size="sm"
                        className="h-7 text-[11.5px]"
                        data-testid="first-event-review-parser-btn"
                        disabled={actionsLockedByAi}
                        onClick={handleReviewParser}
                      >
                        <Code className="w-3.5 h-3.5" strokeWidth={1.5} />
                        {isParserLive ? 'Review / edit parser' : 'Finish in VRL editor'}
                      </Button>
                    ) : (
                      <Link
                        to={parserHref!}
                        className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-md border border-border text-[11.5px] text-foreground hover:bg-accent"
                        data-testid="first-event-review-parser-btn"
                      >
                        <Code className="w-3.5 h-3.5" strokeWidth={1.5} />
                        Review / edit parser
                      </Link>
                    )}
                  </span>
                )}

                {autoParse && synthResult && !isParserLive && (
                  <span
                    className={cn('inline-flex', actionsLockedByAi && 'cursor-not-allowed')}
                    title={actionsLockedByAi ? pivtBusyTip : undefined}
                  >
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-7 text-[11.5px]"
                      data-testid="first-event-agent-btn"
                      disabled={actionsLockedByAi}
                      onClick={() => setAgentSheetOpen(true)}
                    >
                      <Terminal className="w-3.5 h-3.5" strokeWidth={1.5} />
                      Finish with coding agent
                    </Button>
                  </span>
                )}

                {canRefineWithPivt && (
                  <span
                    className={cn('inline-flex', actionsLockedByAi && 'cursor-not-allowed')}
                    title={
                      actionsLockedByAi
                        ? pivtBusyTip
                        : 'Optionally run pivt to map remaining unmapped fields (only replaces the current parser if pivt scores higher)'
                    }
                  >
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-7 text-[11.5px]"
                      data-testid="first-event-refine-pivt-btn"
                      disabled={actionsLockedByAi || promoting || forgeRunning}
                      onClick={() => void handleRefineWithPivt()}
                    >
                      <PivtIcon className={cn('w-3.5 h-3.5 text-primary', aiUpgrading && 'animate-spin')} />
                      {aiUpgrading ? 'Refining with pivt…' : 'Refine with pivt'}
                    </Button>
                  </span>
                )}

                {canSearch && searchQuery && (searchable || isParserLive) && (
                  <span
                    className={cn('inline-flex', actionsLockedByAi && 'cursor-not-allowed')}
                    title={actionsLockedByAi ? pivtBusyTip : undefined}
                  >
                    {(onFinishToSearch && autoParse) || actionsLockedByAi ? (
                      <Button
                        type="button"
                        variant={isParserLive ? 'default' : 'outline'}
                        size="sm"
                        className="h-7 text-[11.5px] shadow-none"
                        data-testid="first-event-search-link"
                        disabled={actionsLockedByAi}
                        onClick={() => onFinishToSearch?.(searchHref)}
                      >
                        <Search className="w-3.5 h-3.5" strokeWidth={1.5} />
                        {isParserLive ? 'Finish & view in search' : 'Search these events'}
                      </Button>
                    ) : (
                      <Link
                        to={searchHref}
                        className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-md border border-border text-[11.5px] text-foreground hover:bg-accent"
                        data-testid="first-event-search-link"
                      >
                        <Search className="w-3.5 h-3.5" strokeWidth={1.5} />
                        {autoParse && isParserLive ? 'Finish & view in search' : 'Search these events'}
                      </Link>
                    )}
                  </span>
                )}
              </div>
              {autoParse && synthResult && !isParserLive && activeVerification?.passed && (
                <div className="pt-0.5">
                  <label
                    className={cn(
                      'inline-flex items-start gap-2 text-[11px] text-muted-foreground select-none',
                      actionsLockedByAi || promoting ? 'cursor-not-allowed opacity-70' : 'cursor-pointer',
                    )}
                    title="Last 20 minutes are back-parsed automatically when promoted."
                  >
                    <Checkbox
                      checked={backparseAllHistorical}
                      disabled={actionsLockedByAi || promoting}
                      onCheckedChange={(checked) => setBackparseAllHistorical(checked === true)}
                      aria-label="Back-parse all older unparsed data in slow lane"
                      data-testid="first-event-backparse-all-toggle"
                      className="size-3.5 mt-0.5 shrink-0"
                    />
                    <span className="leading-snug">
                      <span className="text-foreground/90">
                        Back-parse all older unparsed data in slow lane (may take a while)
                      </span>
                      <span className="block font-mono text-[10px] text-muted-foreground">
                        Last 20 minutes are back-parsed automatically when promoted.
                      </span>
                    </span>
                  </label>
                </div>
              )}
              {actionsLockedByAi && (
                <div
                  data-testid="first-event-pivt-busy-hint"
                  className="inline-flex items-center gap-1.5 font-mono text-[10.5px] text-muted-foreground"
                >
                  <PivtIcon className="w-3 h-3 shrink-0 text-primary animate-spin" />
                  <span>pivt is still running. Actions unlock when it finishes.</span>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {autoParse && (
        <ForgeAgentBundleSheet
          open={agentSheetOpen}
          onOpenChange={setAgentSheetOpen}
          logSourceSlug={firstSource || 'custom_source'}
          sourceName={sourceName}
          logSourceId={logSourceId}
          fingerprint={synthResult?.fingerprint}
          ocsfVersion={activeOcsfVersion}
          samples={capturedSamples}
          parserYaml={promoteResult?.parser_yaml ?? synthResult?.parser_yaml}
          parserVrl={promoteResult?.vrl_code ?? synthResult?.vrl_code ?? synthResult?.parser_vrl}
          verification={activeVerification}
          rejectionReason={promoteResult?.rejection_reason ?? synthResult?.rejection_reason}
          onOpenInVrlEditor={onReviewParser ? handleReviewParser : undefined}
        />
      )}
    </div>
  );
}
