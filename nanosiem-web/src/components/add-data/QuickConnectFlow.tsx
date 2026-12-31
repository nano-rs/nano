// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * 3-Step Quick Connect & Live Auto-Parse Flow (`nanosiem-web`, Wave 23).
 *
 * Ultra-dense connect-first onboarding matching `AddFeed.tsx` and
 * `FirstEventPanel.tsx` pixel-for-pixel:
 *   1. Name & Save     — single display name + inline editable `metadata.log_source`
 *                        slug + compact transport bar (HEC, HTTP JSON, OTLP,
 *                        Syslog / Vector) → 1-click create draft + issue key.
 *   2. Ship logs       — reuses `OneTimeToken` + `IngestEndpointCard` + `SenderSnippets`
 *                        (or Syslog / Vector snippet when no push token is needed).
 *   3. Live ingest &   — compact 5-row mono checklist (`h-6`, `FirstEventPanel` grid),
 *      Auto-Parse        polls `connect-status` every 3s, fetches up to 15 raw events,
 *                        checks `api.parsersForge.status()` dynamically (zero hardcoded
 *                        LLM names), promotes via AI when active, or produces an honest
 *                        `Deterministic draft (no AI)` with 1-click Promote Draft /
 *                        Finish in VRL editor / Finish with coding agent (`DetailSheet`).
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Circle,
  Code,
  ExternalLink,
  Eye,
  Hammer,
  KeyRound,
  Radio,
  Rocket,
  Search,
  Terminal,
  Trash2,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { SamplePreviewCard } from '@/components/add-data/SamplePreviewCard';
import { CopyButton } from '@/components/add-data/CopyButton';
import { IngestEndpointCard } from '@/components/add-data/IngestEndpointCard';
import { ISSUE_TOKEN_PERMISSION } from '@/components/add-data/IssueCredentialPanel';
import { OneTimeToken } from '@/components/add-data/OneTimeToken';
import { SenderSnippets } from '@/components/add-data/SenderSnippets';
import { ForgeAgentBundleSheet } from '@/components/parser/ForgeAgentBundleSheet';
import { selectDiverseSamples } from '@/components/parser/forge-utils';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { MetaRow } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { StatusText } from '@/components/ui/status-text';
import { Term } from '@/components/ui/term';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useIsOcsfOptional } from '@/hooks/useSchemaFieldMap';
import { useToast } from '@/hooks/use-toast';
import {
  INGEST_CREDENTIALS_PATH,
  INGEST_ENDPOINT_QUERY_KEY,
  PROTOCOL_LABEL,
  defaultCredentialLabel,
  type DirectProtocol,
} from '@/lib/add-data-sources';
import { api } from '@/lib/api';
import { INGEST_TOKENS_QUERY_KEY } from '@/lib/api/ingest-tokens';
import {
  CONNECT_STATUS_QUERY_KEY,
  connectDetailQueryKey,
} from '@/lib/api/log-source-connect';
import {
  fetchForgeLiveSamples,
  formatForgeProviderSummary,
  selectBestForgeDraft,
  shouldSkipAutoPivtUpgrade,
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
} from '@/lib/fetch-source-samples';
import type { IngestEndpoint } from '@/lib/api/types';
import { formatTimeUTC } from '@/lib/date-utils';
import {
  FIRST_EVENT_POLL_MS,
  firstEventFacts,
  formatElapsed,
} from '@/lib/first-event';
import { describeIngestCredentialError } from '@/lib/ingest-credential-errors';
import {
  issueIngestCredential,
  type IssuedCredential,
} from '@/lib/ingest-credential-issuance';
import {
  forgetRecentToken,
  markRecentTokenCopied,
  rememberIssuedToken,
  setRecentTokenHidden,
} from '@/lib/recent-issued-tokens';
import { nplFieldEquals } from '@/lib/npl-quote';
import { extractRawLogSample } from '@/lib/raw-log-sample';
import { systemSource } from '@/lib/source-catalog';
import { isHostedHttpsOnlyIngest } from '@/lib/hosted-ingest';
import { cn } from '@/lib/utils';

export type QuickConnectTransport = DirectProtocol | 'syslog_vector';

export interface QuickConnectVrlHandoff {
  sourceId: string;
  name: string;
  slug: string;
  transport: QuickConnectTransport;
  samples: string[];
  vrl: string;
  forgeResult: ForgeSynthResponse | null;
  credentialIssued: boolean;
}

export interface QuickConnectFlowProps {
  /** Pre-fetched ingest endpoint from parent (falls back to internal query). */
  endpoint?: IngestEndpoint;
  endpointError?: Error | null;
  /** Optional initial transport selection (defaults to `'hec'`). */
  initialTransport?: QuickConnectTransport;
  /** Notifies AddFeedHero of current slug and transport summary. */
  onSummaryChange?: (summary: { slug: string; transportLabel: string }) => void;
  /** Notifies parent when an uncopied one-time token is currently visible. */
  onUnsavedTokenChange?: (unsaved: boolean) => void;
  /** Hands draft source, samples, and VRL straight into AddFeed Step 5 Parse. */
  onFinishInVrlEditor?: (handoff: QuickConnectVrlHandoff) => void;
}

const READABLE_COLUMN = 'w-full';
const MAX_WAIT_MS = 30 * 60 * 1000;
const AUTO_PARSE_FETCH_LIMIT = 200;
const AUTO_PARSE_SAMPLE_LIMIT = 36;

const QUICK_TRANSPORTS: Array<{ id: QuickConnectTransport; label: string; push: boolean }> = [
  { id: 'hec', label: 'HEC', push: true },
  { id: 'nano_https', label: 'HTTP JSON', push: true },
  { id: 'otlp_http', label: 'OTLP', push: true },
  { id: 'syslog_vector', label: 'Syslog / Vector', push: false },
];

function sanitizeSlug(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9_-]/g, '_').replace(/^_+|_+$/g, '');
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

function formatPlusElapsed(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return '';
  return `+${formatElapsed(Math.max(0, ms))}`;
}

type ChecklistRowState = 'done' | 'active' | 'pending' | 'warn';

function ChecklistIcon({ state }: { state: ChecklistRowState }) {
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
  if (state === 'active') {
    return <LoadingIcon variant="parse" className="w-4 h-4 text-primary" strokeWidth={1.5} />;
  }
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

function CompactVerificationStrip({
  report,
  backendUsed,
  upgrading = false,
}: {
  report: ForgeVerificationReport;
  backendUsed?: string | null;
  upgrading?: boolean;
}) {
  return (
    <div
      className="rounded-md border border-border bg-background/60 p-2.5 space-y-2"
      data-testid="quick-verification-strip"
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
      {report.errors.length > 0 && (
        upgrading ? (
          <div className="pt-1.5 border-t border-border/60 font-mono text-[10.5px] text-muted-foreground">
            pivt is upgrading this parser to resolve {report.errors.length} gate diagnostic{report.errors.length === 1 ? '' : 's'}…
          </div>
        ) : (
          <ul className="space-y-1 pt-1.5 border-t border-border/60">
            {report.errors.map((err, i) => (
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

function SyslogVectorSnippets({
  hostname,
  slug,
}: {
  hostname: string;
  slug: string;
}) {
  const [tab, setTab] = useState<'vector' | 'syslog'>('vector');
  const safeId = slug.replace(/[^a-z0-9_]/g, '_') || 'source';

  const vectorSnippet = useMemo(
    () =>
      `[transforms.tag_${safeId}]
type = "remap"
inputs = ["my_syslog_input"]
source = '''
."metadata.log_source" = "${slug}"
'''

[sinks.nano_vector]
type = "vector"
inputs = ["tag_${safeId}"]
address = "${hostname}:6000"
version = "2"
tls.enabled = true
tls.ca_file = "/etc/nano/ca.crt"
tls.crt_file = "/etc/nano/${safeId}.crt"
tls.key_file = "/etc/nano/${safeId}.key"`,
    [hostname, safeId, slug],
  );

  const syslogSnippet = useMemo(
    () =>
      `# /etc/rsyslog.d/90-nano-${slug}.conf
# Forward RFC 5424 syslog events to nano listener (${hostname}:514 / TLS 6514)
*.* action(
  type="omfwd"
  target="${hostname}"
  port="514"
  protocol="tcp"
  template="RSYSLOG_SyslogProtocol23Format"
)
# Events tagged with metadata.log_source="${slug}" route directly into this draft.`,
    [hostname, slug],
  );

  const activeBody = tab === 'vector' ? vectorSnippet : syslogSnippet;

  return (
    <div className="rounded-md border border-border bg-card" data-testid="syslog-vector-snippets">
      <div className="flex items-center gap-0.5 px-1.5 h-8 border-b border-border" role="tablist" aria-label="Forwarder">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'vector'}
          onClick={() => setTab('vector')}
          className={cn(
            'h-6 px-2 rounded text-[11.5px]',
            tab === 'vector' ? 'bg-accent text-foreground' : 'text-muted-foreground hover:text-foreground',
          )}
        >
          Vector
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'syslog'}
          onClick={() => setTab('syslog')}
          className={cn(
            'h-6 px-2 rounded text-[11.5px]',
            tab === 'syslog' ? 'bg-accent text-foreground' : 'text-muted-foreground hover:text-foreground',
          )}
        >
          Syslog (RFC 5424)
        </button>
        <span className="flex-1" />
        <CopyButton text={activeBody} aria-label="Copy forwarder snippet" />
      </div>
      <div className="px-3 py-2">
        <div className="text-[11px] text-muted-foreground mb-1.5">
          {tab === 'vector' ? (
            <>
              Tag incoming events with <code className="font-mono">metadata.log_source</code> and forward over
              mutual TLS (<code className="font-mono">:6000</code>, Vector v2). Mint a client certificate under{' '}
              <Link
                to={`${INGEST_CREDENTIALS_PATH}?tab=vector-mtls`}
                className="text-primary hover:underline"
                data-testid="quick-vector-mtls-link"
              >
                Credentials → Vector mTLS
              </Link>
              .
            </>
          ) : (
            'Forward RFC 5424 syslog directly to your nano listener host.'
          )}
        </div>
        <pre
          className="max-h-[220px] overflow-auto scrollbar-thin font-mono text-[11px] leading-[1.55] text-foreground/90 bg-background border border-border rounded p-2 whitespace-pre"
          data-testid="syslog-vector-snippet-body"
        >
          {activeBody}
        </pre>
      </div>
    </div>
  );
}

function QuickStepCard({
  n,
  title,
  state,
  summary,
  testId,
  children,
}: {
  n: number;
  title: React.ReactNode;
  state: 'active' | 'done' | 'pending';
  summary?: React.ReactNode;
  testId: string;
  children?: React.ReactNode;
}) {
  return (
    <section
      className={cn(
        'rounded-md border bg-card',
        state === 'active' ? 'border-input' : 'border-border',
      )}
      data-testid={testId}
      data-state={state}
    >
      <div className="flex items-center gap-3 px-4 py-2.5">
        <span
          className={cn(
            'shrink-0 w-6 h-6 rounded-full inline-flex items-center justify-center font-mono text-[11px] tabular-nums border',
            state === 'done'
              ? 'bg-success/15 text-success border-success/40'
              : state === 'active'
                ? 'bg-primary/15 text-primary border-primary/50'
                : 'bg-muted text-muted-foreground border-border',
          )}
        >
          {state === 'done' ? <Check className="w-3 h-3" strokeWidth={1.5} /> : n}
        </span>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-1.5">
            <SectionLabel as="div">Step {n}</SectionLabel>
            {state === 'active' && <span className="w-1 h-1 rounded-full bg-primary" />}
          </div>
          <div className="text-[13.5px] font-semibold text-foreground leading-tight mt-0.5">
            {title}
          </div>
        </div>
        {summary && <div className="shrink-0">{summary}</div>}
      </div>
      {children != null && (
        <div className="border-t border-border px-4 py-3 space-y-3">{children}</div>
      )}
    </section>
  );
}

export function QuickConnectFlow({
  endpoint: propEndpoint,
  endpointError: propEndpointError,
  initialTransport = 'hec',
  onSummaryChange,
  onUnsavedTokenChange,
  onFinishInVrlEditor,
}: QuickConnectFlowProps) {
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const queryClient = useQueryClient();

  const canCreateSource = hasPermission('log_sources:create');
  const canIssueToken = hasPermission(ISSUE_TOKEN_PERMISSION);
  const canSearch = hasPermission('search:execute');
  const canViewParsers = hasPermission('parsers:view');
  const isOcsf = useIsOcsfOptional();
  const canUseParserAi = capabilities.melod && hasPermission('melod:parser');

  // Fallback endpoint query when QuickConnectFlow is rendered standalone.
  const endpointQuery = useQuery({
    queryKey: INGEST_ENDPOINT_QUERY_KEY,
    queryFn: () => api.getIngestEndpoint(),
    enabled: !propEndpoint,
    staleTime: 60_000,
    retry: 1,
  });
  const endpoint = propEndpoint ?? endpointQuery.data;
  const endpointError = propEndpointError ?? endpointQuery.error ?? null;

  // ------------ Step 1 state ------------
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const slugTouchedRef = useRef(false);
  const [transport, setTransport] = useState<QuickConnectTransport>(initialTransport);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  // Persisted draft & issued key state
  const [sourceId, setSourceId] = useState<string | null>(null);
  const [credential, setCredential] = useState<IssuedCredential | null>(null);
  const [issuedAt, setIssuedAt] = useState<string | null>(null);
  const [tokenCopied, setTokenCopied] = useState(false);
  const [tokenDismissed, setTokenDismissed] = useState(false);

  const isPushTransport = transport !== 'syslog_vector';
  const step1Complete = sourceId !== null && (!isPushTransport || credential !== null);

  // Notify parent hero bar whenever slug or transport changes.
  useEffect(() => {
    const label =
      transport === 'syslog_vector'
        ? 'Syslog / Vector'
        : PROTOCOL_LABEL[transport] ?? transport;
    onSummaryChange?.({ slug, transportLabel: label });
  }, [onSummaryChange, slug, transport]);

  // Warn before closing tab if a one-time token is still visible and uncopied.
  const hasUnsavedToken = Boolean(credential && !tokenCopied && !tokenDismissed);
  useEffect(() => {
    onUnsavedTokenChange?.(hasUnsavedToken);
    return () => onUnsavedTokenChange?.(false);
  }, [hasUnsavedToken, onUnsavedTokenChange]);

  useEffect(() => {
    if (!hasUnsavedToken) return;
    const handler = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', handler);
    return () => window.removeEventListener('beforeunload', handler);
  }, [hasUnsavedToken]);

  const handleNameChange = (value: string) => {
    setName(value);
    if (!slugTouchedRef.current) {
      const derived = sanitizeSlug(value);
      setSlug(derived && systemSource(derived) ? `custom_${derived}` : derived);
    }
  };

  const handleSlugChange = (value: string) => {
    slugTouchedRef.current = true;
    setSlug(value.toLowerCase().replace(/[^a-z0-9_-]/g, '_'));
  };

  const slugReserved = !!slug && systemSource(slug);
  const canSaveStep1 =
    !saving &&
    (sourceId !== null || canCreateSource) &&
    name.trim().length > 0 &&
    slug.trim().length > 0 &&
    !slugReserved &&
    (!isPushTransport || canIssueToken);

  const handleSaveAndIssue = useCallback(async () => {
    if (!canSaveStep1) return;
    setSaving(true);
    setSaveError(null);
    const trimmedName = name.trim();
    const cleanSlug = slug.trim();
    // Reuse already-created draft if token issuance failed on a previous click;
    // keep `id` outside `try` so `catch` knows whether the draft was created.
    let id = sourceId;
    try {
      if (!id) {
        const created = await api.createLogSource({
          name: trimmedName,
          namespace: 'default',
          timezone: 'UTC',
          source_type: 'routed',
          parser_vrl: '',
          match_values: [cleanSlug],
          lifecycle_status: 'draft' as const,
        });
        id = created.id;
        setSourceId(id);
      }

      if (isPushTransport) {
        const issued = await issueIngestCredential(api.ingestTokens, {
          label: defaultCredentialLabel(cleanSlug, transport),
          protocol: transport,
          logSourceId: id,
          sourceSlug: cleanSlug,
        });
        const nowIso = new Date().toISOString();
        rememberIssuedToken(id, issued, { issuedAt: nowIso });
        setCredential(issued);
        setIssuedAt(nowIso);
        void queryClient.invalidateQueries({ queryKey: INGEST_TOKENS_QUERY_KEY });
      } else {
        setIssuedAt(new Date().toISOString());
      }

      void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: ['add-data', 'log-sources'] });
    } catch (err) {
      const tokenPhaseFailed = isPushTransport && id !== null;
      const msg = tokenPhaseFailed
        ? describeIngestCredentialError(err).detail
        : err instanceof Error
          ? err.message
          : 'Could not save log source.';
      setSaveError(msg);
      toast({
        title: tokenPhaseFailed ? 'Could not issue ingest key' : 'Could not create log source',
        description: msg,
        variant: 'destructive',
      });
    } finally {
      setSaving(false);
    }
  }, [canSaveStep1, isPushTransport, name, queryClient, slug, sourceId, toast, transport]);

  // ------------ Step 3: Live ingest polling & Auto-Parse ------------
  const [now, setNow] = useState(() => Date.now());
  const [waitFrom, setWaitFrom] = useState<number | null>(null);
  useEffect(() => {
    if (issuedAt && waitFrom === null) {
      setWaitFrom(new Date(issuedAt).getTime());
    }
  }, [issuedAt, waitFrom]);

  const timedOut = waitFrom !== null && now - waitFrom > MAX_WAIT_MS;

  const connectQuery = useQuery({
    queryKey: connectDetailQueryKey(sourceId ?? ''),
    queryFn: () => api.logSourceConnect.getStatus(sourceId as string),
    enabled: step1Complete && !!sourceId,
    refetchInterval: (query) => {
      if (timedOut) return false;
      const d = query.state.data;
      if (!d || !issuedAt) return FIRST_EVENT_POLL_MS;
      const f = firstEventFacts(d, credential?.credentialId ?? '', issuedAt);
      const hasEvents = f.state === 'searchable' || d.events_24h > 0;
      return hasEvents ? false : FIRST_EVENT_POLL_MS;
    },
    refetchIntervalInBackground: true,
    retry: 1,
  });

  const detail = connectQuery.data;
  const facts = useMemo(
    () => (detail && issuedAt ? firstEventFacts(detail, credential?.credentialId ?? '', issuedAt) : undefined),
    [credential?.credentialId, detail, issuedAt],
  );

  const [fallbackSeenAt, setFallbackSeenAt] = useState<string | null>(null);
  useEffect(() => {
    if (!detail || !step1Complete) return;
    if (detail.events_24h > 0 && !facts?.searchableAt && !fallbackSeenAt) {
      setFallbackSeenAt(detail.last_seen ?? new Date().toISOString());
    }
  }, [detail, facts?.searchableAt, fallbackSeenAt, step1Complete]);

  const searchableAt = facts?.searchableAt ?? fallbackSeenAt;
  const receivedAt = facts?.receivedAt ?? searchableAt;
  const eventsSearchable = searchableAt !== null;
  const eventsReceived = receivedAt !== null || eventsSearchable;
  const events24h = detail?.events_24h ?? 0;

  // Auto-parse state
  const [autoParseOnFirstEvent, setAutoParseOnFirstEvent] = useState(true);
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

  const autoParseTriggeredRef = useRef(false);
  const runIdRef = useRef(0);
  const manualPromotedRunRef = useRef<number | null>(null);

  const forgeRunning = forgePhase === 'fetching' || forgePhase === 'synthesizing';
  const isParserLive = Boolean(promoteResult?.promoted || synthResult?.promoted);

  // Tick live elapsed clock while waiting for events or while forging.
  useEffect(() => {
    if (!step1Complete) return;
    const needsTick = (!eventsSearchable && !timedOut) || forgeRunning;
    if (!needsTick) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [eventsSearchable, forgeRunning, step1Complete, timedOut]);

  const runAutoParse = useCallback(async () => {
    if (!sourceId || !slug) return;
    const canUseForgeSamples =
      isOcsf && canViewParsers && typeof api.parsersForge?.samples === 'function';
    if (!canUseForgeSamples && !canSearch) {
      setForgePhase('error');
      setForgeError('Missing search:execute permission to pull recent raw events for auto-parse.');
      return;
    }
    const myRun = ++runIdRef.current;
    autoParseTriggeredRef.current = true;

    const startedIso = new Date().toISOString();
    manualPromotedRunRef.current = null;
    setForgeStartedAt(startedIso);
    setForgeCompletedAt(null);
    setForgeError(null);
    setAiFallbackNotice(null);
    setAiUpgrading(false);
    setSynthResult(null);
    setPromoteResult(null);
    setForgePhase('fetching');
    setNow(Date.now());

    try {
      // 1. Prefer zero-scan stratified live shapes across all observed shapes (`NAN-6237`),
      //    falling back cleanly to bounded `api.search` raw log projection when empty.
      let samples: string[] = [];
      if (canUseForgeSamples) {
        try {
          const liveShapes = await fetchForgeLiveSamples(
            {
              source_type: slug,
              log_source_id: sourceId,
              mode: 'all',
              limit: FORGE_LIVE_SAMPLES_LIMIT,
            },
            { signal: unmountAbortRef.current?.signal },
          );
          if (!mountedRef.current || runIdRef.current !== myRun) return;
          if (liveShapes && Array.isArray(liveShapes.samples) && liveShapes.samples.length > 0) {
            samples = boundEtchSamples(liveShapes.samples, {
              maxSamples: FORGE_LIVE_SAMPLES_LIMIT,
              maxSampleBytes: MAX_ETCH_SAMPLE_BYTES,
              maxTotalBytes: MAX_ETCH_TOTAL_BYTES,
            });
          }
        } catch (err) {
          if (!mountedRef.current || runIdRef.current !== myRun || isAbortError(err)) return;
          if (!canSearch) {
            throw err;
          }
          // Fall through gracefully to raw search below when permitted.
        }
      }

      if (samples.length === 0) {
        if (!canSearch) {
          setForgePhase('error');
          setForgeError('No raw events indexed yet. Wait a few seconds and click Auto-parse now.');
          return;
        }
        const end = new Date();
        const start = new Date(end.getTime() - 24 * 60 * 60 * 1000);
        const searchRes = await api.search({
          query: `${nplFieldEquals('metadata.log_source', slug)} | fields ${FORGE_SAMPLE_FIELDS}`,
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
        setForgeError('No raw events indexed yet. Wait a few seconds and click Auto-parse now.');
        return;
      }
      setCapturedSamples(samples);

      // 2. Check dynamic Forge status (zero hardcoded LLM model names).
      setForgePhase('synthesizing');
      let status: ForgeStatusResponse | null = null;
      try {
        status = await api.parsersForge.status();
      } catch {
        status = null;
      }
      if (!mountedRef.current || runIdRef.current !== myRun) return;
      setForgeStatus(status);

      const summary = status ? formatForgeProviderSummary(status) : { modeLabel: 'Offline deterministic', detail: 'deterministic', isOffline: true };
      const aiActive = !summary.isOffline && canUseParserAi;
      setUsedAiMode(aiActive);

      // 3. Two-stage progressive synthesis when AI is active:
      //    Stage 1: instant (<1s) deterministic 5-Gate preview so the operator sees
      //             gate results, coverage, and canonical OCSF output immediately.
      //    Stage 2: live pivt synthesis upgrades the preview in place and auto-promotes
      //             when all 5 gates pass. If pivt times out or fails, the already-rendered
      //             deterministic offline draft is kept cleanly.
      let effectiveAiMode = aiActive;
      let res: ForgeSynthResponse;
      if (aiActive) {
        let offlinePreview: ForgeSynthResponse | null = null;
        try {
          offlinePreview = await api.parsersForge.synth(
            {
              samples,
              source_hint: slug,
              log_source_id: sourceId,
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
          setAiUpgrading(true);
          try {
            res = await api.parsersForge.synth(
              {
                samples,
                source_hint: slug,
                log_source_id: sourceId,
                promote: false,
              },
              { signal: unmountAbortRef.current?.signal },
            );
          } catch (aiErr) {
            if (!mountedRef.current || runIdRef.current !== myRun) return;
            setAiUpgrading(false);
            const detail = aiErr instanceof Error ? aiErr.message : 'request failed';
            const isTimeout = /timeout|timed out|abort/i.test(detail);
            effectiveAiMode = false;
            setUsedAiMode(false);
            if (offlinePreview) {
              setAiFallbackNotice(
                isTimeout
                  ? `pivt synthesis timed out (${detail}). Keeping deterministic offline draft.`
                  : `pivt synthesis error (${detail}). Keeping deterministic offline draft.`,
              );
              res = offlinePreview;
            } else {
              setAiFallbackNotice(
                isTimeout
                  ? `pivt synthesis timed out (${detail}). Generated deterministic offline draft instead.`
                  : `pivt synthesis error (${detail}). Generated deterministic offline draft instead.`,
              );
              res = await api.parsersForge.synth(
                {
                  samples,
                  source_hint: slug,
                  log_source_id: sourceId,
                  promote: false,
                  provider: 'offline',
                },
                { signal: unmountAbortRef.current?.signal },
              );
            }
          }
          if (!mountedRef.current || runIdRef.current !== myRun) return;
          setAiUpgrading(false);

          if (manualPromotedRunRef.current === myRun) {
            setForgeCompletedAt(new Date().toISOString());
            setForgePhase('done');
            return;
          }

          // Never regress a passing or higher-coverage offline preview into a weaker LLM draft.
          // Keep `effectiveAiMode` true when Stage 2 completed cleanly so the winning verified
          // offline parser still auto-promotes in Enterprise mode.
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
            source_hint: slug,
            log_source_id: sourceId,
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

      // 4. When AI mode is active and all 5 OCSF gates passed, promote live automatically.
      if (res.promoted) {
        setPromotedAt(completedIso);
        void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
        void queryClient.invalidateQueries({ queryKey: connectDetailQueryKey(sourceId) });
        void queryClient.invalidateQueries({ queryKey: ['add-data', 'log-sources'] });
        toast({
          title: `Parser live: ${res.parser_name}`,
          description: res.log_source_message ?? `OCSF ${res.ocsf_version} parser is now live.`,
        });
      } else if (effectiveAiMode && res.verification.passed) {
        setPromoting(true);
        try {
          const promotedRes = await api.parsersForge.promote({
            yaml: res.parser_yaml,
            source_hint: slug,
            log_source_id: sourceId,
            samples,
            change_reason: 'quick-connect auto-parse',
          });
          if (!mountedRef.current || runIdRef.current !== myRun) return;
          setPromoteResult(promotedRes);
          if (promotedRes.promoted) {
            setPromotedAt(new Date().toISOString());
            void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
            void queryClient.invalidateQueries({ queryKey: connectDetailQueryKey(sourceId) });
            void queryClient.invalidateQueries({ queryKey: ['add-data', 'log-sources'] });
            toast({
              title: `Parser live: ${promotedRes.parser_name}`,
              description: promotedRes.log_source_message ?? `OCSF ${promotedRes.ocsf_version ?? res.ocsf_version} parser is now live.`,
            });
          }
        } catch (promoErr) {
          if (!mountedRef.current || runIdRef.current !== myRun) return;
          const msg = promoErr instanceof Error ? promoErr.message : 'Auto-promotion failed';
          toast({
            title: 'Draft ready, auto-promote failed',
            description: msg,
            variant: 'destructive',
          });
        } finally {
          if (mountedRef.current && runIdRef.current === myRun) {
            setPromoting(false);
          }
        }
      }
    } catch (err) {
      if (!mountedRef.current || runIdRef.current !== myRun) return;
      const msg = err instanceof Error ? err.message : 'Auto-parse failed';
      setAiUpgrading(false);
      setForgePhase('error');
      setForgeError(msg);
      toast({
        title: 'Auto-parse failed',
        description: msg,
        variant: 'destructive',
      });
    }
  }, [canSearch, canUseParserAi, canViewParsers, isOcsf, queryClient, slug, sourceId, toast]);

  // Automatically trigger Auto-Parse once when first events become searchable.
  useEffect(() => {
    if (
      !step1Complete ||
      !eventsSearchable ||
      !autoParseOnFirstEvent ||
      !canSearch ||
      autoParseTriggeredRef.current ||
      forgePhase !== 'idle'
    ) {
      return;
    }
    void runAutoParse();
  }, [autoParseOnFirstEvent, canSearch, eventsSearchable, forgePhase, runAutoParse, step1Complete]);

  const handlePromoteDraft = useCallback(async () => {
    if (!synthResult || !sourceId || promoting) return;
    setPromoting(true);
    try {
      const res = await api.parsersForge.promote({
        yaml: synthResult.parser_yaml,
        source_hint: slug,
        log_source_id: sourceId,
        samples: capturedSamples.length > 0 ? capturedSamples : undefined,
      });
      if (!mountedRef.current) return;
      setPromoteResult(res);
      if (res.promoted) {
        manualPromotedRunRef.current = runIdRef.current;
        setPromotedAt(new Date().toISOString());
        void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
        void queryClient.invalidateQueries({ queryKey: connectDetailQueryKey(sourceId) });
        void queryClient.invalidateQueries({ queryKey: ['add-data', 'log-sources'] });
        toast({
          title: `Parser live: ${res.parser_name}`,
          description: res.log_source_message ?? `OCSF ${res.ocsf_version ?? synthResult.ocsf_version} parser is now live.`,
        });
      } else {
        toast({
          title: 'Promotion blocked by 5-Gate check',
          description: res.rejection_reason || 'Review gate diagnostics or finish in the VRL editor.',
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
  }, [capturedSamples, promoting, queryClient, slug, sourceId, synthResult, toast]);

  const handleRefineWithPivt = useCallback(async () => {
    if (!synthResult || !sourceId || !slug || capturedSamples.length === 0 || aiUpgrading || promoting) return;
    const baseline = synthResult;
    const myRun = ++runIdRef.current;
    setAiUpgrading(true);
    setAiFallbackNotice(null);
    setForgeError(null);
    try {
      const aiRes = await api.parsersForge.synth(
        {
          samples: capturedSamples,
          source_hint: slug,
          log_source_id: sourceId,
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
            source_hint: slug,
            log_source_id: sourceId,
            samples: capturedSamples,
            change_reason: 'quick-connect pivt refine',
          });
          if (!mountedRef.current || runIdRef.current !== myRun) return;
          setPromoteResult(promotedRes);
          if (promotedRes.promoted) {
            setPromotedAt(new Date().toISOString());
            void queryClient.invalidateQueries({ queryKey: CONNECT_STATUS_QUERY_KEY });
            void queryClient.invalidateQueries({ queryKey: connectDetailQueryKey(sourceId) });
            void queryClient.invalidateQueries({ queryKey: ['add-data', 'log-sources'] });
            toast({
              title: `Parser refined with pivt: ${promotedRes.parser_name}`,
              description: promotedRes.log_source_message ?? `OCSF ${promotedRes.ocsf_version ?? aiRes.ocsf_version} parser is now live.`,
            });
          }
        } finally {
          if (mountedRef.current && runIdRef.current === myRun) setPromoting(false);
        }
      }
    } catch (err) {
      if (!mountedRef.current || runIdRef.current !== myRun) return;
      const detail = err instanceof Error ? err.message : 'request failed';
      setSynthResult(baseline);
      setUsedAiMode(false);
      setAiFallbackNotice(`pivt refinement error (${detail}). Keeping deterministic offline parser.`);
    } finally {
      if (mountedRef.current && runIdRef.current === myRun) setAiUpgrading(false);
    }
  }, [aiUpgrading, capturedSamples, promoting, queryClient, slug, sourceId, synthResult, toast]);

  const handleOpenVrlEditor = useCallback(() => {
    if (!sourceId || !onFinishInVrlEditor) return;
    const vrlCode =
      promoteResult?.vrl_code ||
      synthResult?.vrl_code ||
      synthResult?.parser_vrl ||
      '';
    onFinishInVrlEditor({
      sourceId,
      name: name.trim() || slug,
      slug,
      transport,
      samples: capturedSamples,
      vrl: vrlCode,
      forgeResult: synthResult,
      credentialIssued: credential !== null,
    });
  }, [
    capturedSamples,
    credential,
    name,
    onFinishInVrlEditor,
    promoteResult?.vrl_code,
    slug,
    sourceId,
    synthResult,
    transport,
  ]);

  const activeVerification = promoteResult?.verification ?? synthResult?.verification ?? null;
  const activeOcsfVersion = promoteResult?.ocsf_version ?? synthResult?.ocsf_version ?? '1.10.0';
  const providerSummary = forgeStatus ? formatForgeProviderSummary(forgeStatus) : null;
  const isDeterministicNoAi = usedAiMode === false;

  const searchQuery = slug ? nplFieldEquals('metadata.log_source', slug) : '';
  const searchHref = searchQuery ? `/search#q=${encodeURIComponent(searchQuery)}` : '/search';

  const issuedMs = issuedAt ? new Date(issuedAt).getTime() : null;
  const receivedMs = receivedAt ? new Date(receivedAt).getTime() : null;
  const searchableMs = searchableAt ? new Date(searchableAt).getTime() : null;
  const forgeStartMs = forgeStartedAt ? new Date(forgeStartedAt).getTime() : null;
  const forgeDoneMs = forgeCompletedAt ? new Date(forgeCompletedAt).getTime() : null;
  const promotedMs = promotedAt ? new Date(promotedAt).getTime() : null;

  const row4State: ChecklistRowState = forgeRunning
    ? 'active'
    : forgePhase === 'error'
      ? 'warn'
      : forgePhase === 'done'
        ? activeVerification?.passed
          ? 'done'
          : 'warn'
        : 'pending';

  const row5State: ChecklistRowState = isParserLive
    ? 'done'
    : promoting
      ? 'active'
      : 'pending';

  const livePanelTitle = isParserLive
    ? 'Parser live'
    : aiUpgrading && synthResult
      ? 'Instant preview ready, upgrading with pivt'
      : forgeRunning
        ? 'Auto-parsing with etch'
        : forgePhase === 'done' && isDeterministicNoAi
          ? 'Deterministic draft ready'
          : forgePhase === 'done'
            ? 'Draft ready for review'
            : eventsSearchable
              ? 'First events searchable (raw)'
              : 'Waiting for first events';

  const previewSourceLabel = synthResult
    ? aiUpgrading
      ? 'deterministic preview (upgrading with pivt)'
      : isDeterministicNoAi
        ? 'deterministic offline'
        : 'pivt'
    : undefined;
  const actionsLockedByAi = aiUpgrading || (forgeRunning && usedAiMode === true && !isParserLive);
  const canRefineWithPivt = Boolean(
    canUseParserAi &&
      forgeStatus?.via_melod &&
      synthResult &&
      usedAiMode === false &&
      capturedSamples.length > 0,
  );
  const pivtBusyTip = 'pivt is still upgrading this parser. Wait for it to finish';

  return (
    <div className={cn(READABLE_COLUMN, 'space-y-3')} data-testid="quick-connect-flow">
      {/* Step 1: Name & Save */}
      <QuickStepCard
        n={1}
        title="Name your log source"
        state={step1Complete ? 'done' : 'active'}
        testId="quick-step-1"
        summary={
          step1Complete ? (
            <MetaRow className="gap-x-3 text-[11px]">
              <span>{name}</span>
              <span className="font-mono text-foreground/80">metadata.log_source={slug}</span>
              <span>{transport === 'syslog_vector' ? 'Syslog / Vector' : PROTOCOL_LABEL[transport]}</span>
            </MetaRow>
          ) : undefined
        }
      >
        {!step1Complete && (
          <div className="max-w-[820px] space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label
                  htmlFor="quick-source-name"
                  className="block text-[10.5px] font-medium text-foreground/80 mb-1"
                >
                  Log source name <span className="text-destructive">*</span>
                </label>
                <input
                  id="quick-source-name"
                  aria-label="Log source name"
                  value={name}
                  disabled={saving}
                  onChange={(e) => handleNameChange(e.target.value)}
                  placeholder="e.g. Palo Alto PAN-OS or Vercel"
                  className="h-8 w-full rounded-md border border-input bg-background px-2.5 text-[12.5px] text-foreground placeholder:text-muted-foreground/60 focus:border-primary focus:outline-none disabled:opacity-60"
                />
              </div>

              <div>
                <label
                  htmlFor="quick-source-slug"
                  className="block text-[10.5px] font-medium text-foreground/80 mb-1"
                >
                  Target route key <span className="font-mono text-[10px] text-muted-foreground">(OCSF)</span>
                </label>
                <div className="flex items-center h-8 rounded-md border border-input bg-background focus-within:border-primary">
                  <span className="shrink-0 pl-2.5 font-mono text-[10.5px] text-muted-foreground/70 select-none">
                    metadata.log_source=
                  </span>
                  <input
                    id="quick-source-slug"
                    aria-label="metadata.log_source slug"
                    data-testid="quick-source-slug"
                    value={slug}
                    disabled={saving || sourceId !== null}
                    onChange={(e) => handleSlugChange(e.target.value)}
                    placeholder="palo_alto_panos"
                    className="h-full min-w-0 flex-1 bg-transparent pl-1 pr-2.5 font-mono text-[12px] text-foreground placeholder:text-muted-foreground/50 focus:outline-none disabled:opacity-60"
                  />
                </div>
                {slugReserved && (
                  <div className="text-[10.5px] text-destructive mt-1">
                    <span className="font-mono">{slug}</span> is a reserved system lane; choose another slug.
                  </div>
                )}
              </div>
            </div>

            <div>
              <div className="text-[10.5px] font-medium text-foreground/80 mb-1">
                <Term id="transport">Transport</Term>
              </div>
              <div
                role="radiogroup"
                aria-label="Transport"
                data-testid="quick-transport-group"
                className={cn(
                  'grid grid-cols-2 gap-0.5 rounded-md border border-border bg-background p-0.5',
                  isHostedHttpsOnlyIngest() ? 'sm:grid-cols-3' : 'sm:grid-cols-4',
                )}
              >
                {(isHostedHttpsOnlyIngest()
                  ? QUICK_TRANSPORTS.filter((opt) => opt.push)
                  : QUICK_TRANSPORTS
                ).map((opt) => {
                  const selected = transport === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      disabled={saving || sourceId !== null}
                      data-testid={`quick-transport-${opt.id}`}
                      onClick={() => setTransport(opt.id)}
                      className={cn(
                        'h-7 px-2.5 rounded-[4px] text-[11.5px] font-medium transition-colors whitespace-nowrap',
                        selected
                          ? 'bg-primary/15 text-primary'
                          : 'text-muted-foreground hover:text-foreground hover:bg-foreground/[0.04]',
                        (saving || sourceId !== null) && 'opacity-60 cursor-not-allowed',
                      )}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>
            </div>

            {saveError && (
              <div
                role="alert"
                data-testid="quick-save-error"
                className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/[0.05] px-3 py-2 text-[11.5px] text-destructive"
              >
                <AlertTriangle className="w-3.5 h-3.5 mt-0.5 shrink-0" strokeWidth={1.5} />
                <span>{saveError}</span>
              </div>
            )}

            <div className="flex items-center gap-2.5 pt-0.5">
              <Button
                type="button"
                size="sm"
                className="h-8 text-[12px] shadow-none"
                data-testid="quick-connect-save-btn"
                disabled={!canSaveStep1}
                onClick={() => void handleSaveAndIssue()}
              >
                {saving ? (
                  <LoadingIcon variant="parse" className="w-3.5 h-3.5" strokeWidth={1.5} />
                ) : (
                  <KeyRound className="w-3.5 h-3.5" strokeWidth={1.5} />
                )}
                {saving
                  ? isPushTransport
                    ? 'Saving & issuing key…'
                    : 'Saving…'
                  : isPushTransport
                    ? sourceId
                      ? 'Retry issue key'
                      : 'Save & issue key'
                    : 'Save & continue'}
              </Button>
              {!canCreateSource && sourceId === null ? (
                <span className="font-mono text-[10.5px] text-muted-foreground">
                  Needs log_sources:create to create a log source.
                </span>
              ) : isPushTransport && !canIssueToken ? (
                <span className="font-mono text-[10.5px] text-muted-foreground">
                  Needs {ISSUE_TOKEN_PERMISSION} to issue an ingest key.
                </span>
              ) : null}
            </div>
          </div>
        )}
      </QuickStepCard>

      {/* Step 2: Ship logs */}
      <QuickStepCard
        n={2}
        title="Send events to nano"
        state={!step1Complete ? 'pending' : eventsSearchable ? 'done' : 'active'}
        testId="quick-step-2"
        summary={
          !step1Complete ? (
            <span className="text-[11px] text-muted-foreground/70">After step 1</span>
          ) : eventsSearchable ? (
            <span className="font-mono text-[10.5px] text-success tabular-nums">
              {events24h.toLocaleString()} events received
            </span>
          ) : (
            <span className="text-[11px] text-muted-foreground">Send now</span>
          )
        }
      >
        {step1Complete && (
          <>
            {isPushTransport && credential && (
              <>
                {!tokenDismissed ? (
                  <OneTimeToken
                    credential={credential}
                    copied={tokenCopied}
                    onCopied={() => {
                      setTokenCopied(true);
                      if (sourceId) markRecentTokenCopied(sourceId, credential.requestId);
                    }}
                    onDismiss={() => {
                      setTokenDismissed(true);
                      if (sourceId) setRecentTokenHidden(sourceId, credential.requestId, true);
                    }}
                  />
                ) : (
                  <div className="flex items-center gap-2 rounded-md border border-border bg-background/60 px-3 h-8 font-mono text-[10.5px] text-muted-foreground">
                    <KeyRound className="w-3 h-3 text-success shrink-0" strokeWidth={1.5} />
                    <span className="truncate">
                      Key <strong className="text-foreground">{credential.label}</strong> ({credential.tokenPrefix}…) saved.
                    </span>
                    <span className="flex-1" />
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-6 px-2 text-[10.5px] gap-1 shadow-none"
                      data-testid="quick-reshow-token-btn"
                      onClick={() => {
                        setTokenDismissed(false);
                        if (sourceId) setRecentTokenHidden(sourceId, credential.requestId, false);
                      }}
                    >
                      <Eye className="w-3 h-3" strokeWidth={1.5} />
                      Re-show key
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="h-6 px-1.5 text-[10.5px] text-muted-foreground hover:text-destructive"
                      title="Forget key from this browser tab"
                      onClick={() => {
                        if (sourceId) forgetRecentToken(sourceId, credential.requestId);
                        setCredential(null);
                      }}
                    >
                      <Trash2 className="w-3 h-3" strokeWidth={1.5} />
                    </Button>
                  </div>
                )}

                {endpointError ? (
                  <div role="alert" className="text-[11.5px] text-destructive">
                    Could not load <Term id="ingest-endpoint">ingest endpoint</Term>: {endpointError.message}
                  </div>
                ) : !endpoint ? (
                  <div className="text-[11.5px] text-muted-foreground">Loading ingest endpoint…</div>
                ) : (
                  <>
                    <IngestEndpointCard endpoint={endpoint} protocol={transport} />
                    <SenderSnippets
                      linear
                      endpoint={endpoint}
                      protocol={transport}
                      label={credential.label}
                      token={tokenDismissed ? undefined : credential.token}
                    />
                  </>
                )}
              </>
            )}

            {!isPushTransport && (
              <SyslogVectorSnippets
                hostname={endpoint?.hostname ?? '<nano-host>'}
                slug={slug}
              />
            )}
          </>
        )}
      </QuickStepCard>

      {/* Step 3: Live ingest & Auto-Parse */}
      <QuickStepCard
        n={3}
        title={
          <>
            Verify stream &amp; auto-parse to <Term id="ocsf">OCSF</Term> 1.10.0
          </>
        }
        state={!step1Complete ? 'pending' : isParserLive ? 'done' : 'active'}
        testId="quick-step-3"
        summary={
          !step1Complete ? (
            <span className="text-[11px] text-muted-foreground/70">After step 1</span>
          ) : isParserLive ? (
            <StatusText tone="success" dot={false} className="font-mono text-[10.5px]">
              OCSF {activeOcsfVersion} live
            </StatusText>
          ) : (
            <span className="text-[11px] text-muted-foreground">
              {forgeRunning ? 'Auto-parsing' : eventsSearchable ? 'Receiving' : 'Listening'}
            </span>
          )
        }
      >
        {step1Complete && sourceId && (
          <div
            className="rounded-md border border-border bg-background/40"
            data-testid="quick-live-panel"
            role="region"
            aria-label="Live ingest and auto-parse"
          >
            {/* Header strip */}
            <div className="flex flex-wrap items-center gap-2 px-3 min-h-8 py-1 border-b border-border bg-card/40">
              <Radio className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} />
              <span className="text-[12px] font-medium text-foreground">{livePanelTitle}</span>
              <span className="font-mono text-[10.5px] text-muted-foreground truncate">
                metadata.log_source={slug}
              </span>
              <span className="flex-1" />
              <label className="inline-flex items-center gap-1.5 text-[11px] text-muted-foreground cursor-pointer select-none">
                <Checkbox
                  checked={autoParseOnFirstEvent}
                  onCheckedChange={(checked) => setAutoParseOnFirstEvent(checked === true)}
                  aria-label="Auto-parse on first event"
                  data-testid="quick-auto-parse-toggle"
                  className="size-3.5"
                />
                <span>Auto-parse on first event</span>
              </label>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-6 px-2 text-[10.5px] font-mono shadow-none"
                data-testid="quick-auto-parse-now"
                disabled={forgeRunning || promoting}
                onClick={() => void runAutoParse()}
              >
                <Hammer className="w-3 h-3" strokeWidth={1.5} />
                {forgeRunning ? 'Parsing…' : 'Auto-parse now'}
              </Button>
            </div>

            {/* 5-row mono checklist matching FirstEventPanel grid */}
            <ol className="px-3 py-2 space-y-1" data-testid="quick-checklist">
              {/* Row 1: Key issued */}
              <li
                className="grid grid-cols-[16px_minmax(0,1fr)_auto_auto] items-center gap-2 h-6"
                data-testid="quick-step-key"
                data-state="done"
              >
                <ChecklistIcon state="done" />
                <span className="text-[12px] text-foreground truncate">
                  {isPushTransport ? 'Key issued' : 'Source created'}
                </span>
                <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
                  {issuedAt ? formatTimeUTC(issuedAt) : ''}
                </span>
                <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums w-[88px] text-right" />
              </li>

              {/* Row 2: First events received */}
              <li
                className="grid grid-cols-[16px_minmax(0,1fr)_auto_auto] items-center gap-2 h-6"
                data-testid="quick-step-received"
                data-state={eventsReceived ? 'done' : 'active'}
              >
                <ChecklistIcon state={eventsReceived ? 'done' : 'active'} />
                <span className="text-[12px] text-foreground truncate">
                  First events received
                </span>
                <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
                  {receivedAt ? formatTimeUTC(receivedAt) : ''}
                </span>
                <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums w-[88px] text-right">
                  {eventsReceived
                    ? issuedMs !== null && receivedMs !== null
                      ? formatPlusElapsed(receivedMs - issuedMs)
                      : ''
                    : issuedMs !== null
                      ? formatElapsed(Math.max(0, now - issuedMs))
                      : ''}
                </span>
              </li>

              {/* Row 3: Events searchable (raw) */}
              <li
                className="grid grid-cols-[16px_minmax(0,1fr)_auto_auto] items-center gap-2 h-6"
                data-testid="quick-step-searchable"
                data-state={eventsSearchable ? 'done' : eventsReceived ? 'active' : 'pending'}
              >
                <ChecklistIcon state={eventsSearchable ? 'done' : eventsReceived ? 'active' : 'pending'} />
                <div className="flex items-center gap-2 min-w-0">
                  <span className={cn('text-[12px] truncate', eventsSearchable ? 'text-foreground' : 'text-muted-foreground')}>
                    Events searchable (raw)
                  </span>
                  {eventsSearchable && (
                    <>
                      {events24h > 0 && (
                        <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
                          {events24h.toLocaleString()} evt
                        </span>
                      )}
                      {canSearch && (
                        <Link
                          to={searchHref}
                          data-testid="quick-search-raw-link"
                          className="inline-flex items-center gap-1 font-mono text-[10.5px] text-primary hover:underline shrink-0"
                        >
                          Search raw
                          <ExternalLink className="w-2.5 h-2.5" strokeWidth={1.5} />
                        </Link>
                      )}
                    </>
                  )}
                </div>
                <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
                  {searchableAt ? formatTimeUTC(searchableAt) : ''}
                </span>
                <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums w-[88px] text-right">
                  {eventsSearchable
                    ? receivedMs !== null && searchableMs !== null
                      ? formatPlusElapsed(searchableMs - receivedMs)
                      : ''
                    : eventsReceived && receivedMs !== null
                      ? formatElapsed(Math.max(0, now - receivedMs))
                      : ''}
                </span>
              </li>

              {/* Row 4: Auto-parsing with ocsf-forge */}
              <li
                className="grid grid-cols-[16px_minmax(0,1fr)_auto_auto] items-center gap-2 h-6"
                data-testid="quick-step-autoparse"
                data-state={row4State}
              >
                <ChecklistIcon state={row4State} />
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
                      ? formatPlusElapsed(forgeDoneMs - forgeStartMs)
                      : ''}
                </span>
              </li>

              {/* Row 5: Parser live */}
              <li
                className="grid grid-cols-[16px_minmax(0,1fr)_auto_auto] items-center gap-2 h-6"
                data-testid="quick-step-live"
                data-state={row5State}
              >
                <ChecklistIcon state={row5State} />
                <div className="flex items-center gap-2 min-w-0">
                  <span className={cn('text-[12px] truncate', isParserLive ? 'text-foreground font-medium' : 'text-muted-foreground')}>
                    Parser live
                  </span>
                  {isParserLive && (
                    <span
                      className="font-mono text-[10.5px] text-success tabular-nums truncate"
                      data-testid="quick-parser-live-meta"
                    >
                      OCSF {activeOcsfVersion} live
                    </span>
                  )}
                </div>
                <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
                  {promotedAt ? formatTimeUTC(promotedAt) : ''}
                </span>
                <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums w-[88px] text-right">
                  {promotedMs !== null && forgeStartMs !== null
                    ? formatPlusElapsed(promotedMs - forgeStartMs)
                    : ''}
                </span>
              </li>
            </ol>

            {/* Poll timeout notice */}
            {timedOut && !eventsSearchable && (
              <div className="px-3 pb-2.5 flex items-center gap-2 text-[11px] text-muted-foreground" role="status">
                <span>Stopped checking after 30 minutes.</span>
                <button
                  type="button"
                  className="h-6 px-2 rounded border border-border text-[11px] text-foreground hover:bg-accent"
                  onClick={() => {
                    const t = Date.now();
                    setWaitFrom(t);
                    setNow(t);
                    void connectQuery.refetch();
                  }}
                >
                  Keep waiting
                </button>
              </div>
            )}

            {/* Auto-parse error notice */}
            {forgeError && (
              <div className="px-3 pb-3">
                <div
                  role="alert"
                  data-testid="quick-forge-error"
                  className="flex items-center gap-2 rounded-md border border-destructive/40 bg-destructive/[0.04] px-3 py-2 text-[11.5px] text-destructive"
                >
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} />
                  <span className="flex-1 min-w-0">{forgeError}</span>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-6 px-2 text-[10.5px] font-mono text-foreground"
                    onClick={() => void runAutoParse()}
                  >
                    Retry
                  </Button>
                </div>
              </div>
            )}

            {/* Live 5-Gate pending strip during Stage-1 deterministic check so gate status is visible first */}
            {forgeRunning && !synthResult && (
              <div className="px-3 pb-2.5 border-t border-border/60 pt-2.5">
                <div
                  className="rounded-md border border-border bg-background/60 p-2.5 space-y-2"
                  data-testid="quick-verification-pending"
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

            {/* Verification strip (shown above sample preview so 5-Gate + coverage are immediately visible) */}
            {synthResult && (
              <div className="px-3 pb-2.5 space-y-2 border-t border-border/60 pt-2.5">
                <div className="flex flex-wrap items-center gap-2.5 text-[11px]">
                  <span className="font-mono font-semibold text-foreground">{synthResult.parser_name}</span>
                  {aiUpgrading && !isParserLive && (
                    <span
                      data-testid="quick-ai-upgrading-badge"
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
                      data-testid="quick-deterministic-badge"
                      tone="warning"
                    >
                      Deterministic draft (no AI)
                    </StatusText>
                  )}
                  {isParserLive && (
                    <StatusText
                      data-testid="quick-promoted-badge"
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
                    data-testid="quick-ai-fallback-notice"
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

                {(promoteResult?.rejection_reason || synthResult.rejection_reason) && !isParserLive && (
                  <div className="font-mono text-[10.5px] text-destructive">
                    {promoteResult?.rejection_reason || synthResult.rejection_reason}
                  </div>
                )}

                {activeVerification && (
                  <CompactVerificationStrip
                    report={activeVerification}
                    backendUsed={synthResult.backend_used}
                    upgrading={aiUpgrading && !isParserLive}
                  />
                )}
              </div>
            )}

            {/* Live Raw / auto-switching Parsed OCSF preview */}
            {(capturedSamples.length > 0 || (activeVerification?.parsed_samples?.length ?? 0) > 0) && (
              <div className="px-3 pb-2.5">
                <SamplePreviewCard
                  rawSamples={capturedSamples}
                  parsedSamples={activeVerification?.parsed_samples}
                  sourceLabel={previewSourceLabel}
                  testId="quick-sample-preview"
                />
              </div>
            )}

            {/* Mode-specific actions */}
            {synthResult && (
              <div className="px-3 pb-3">

                {/* Actions for unpromoted draft (Open-Core / No AI or gated AI draft) */}
                {!isParserLive && (
                  <div className="space-y-1.5 pt-0.5" data-testid="quick-draft-actions">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={cn('inline-flex', actionsLockedByAi && 'cursor-not-allowed')}
                        title={
                          actionsLockedByAi
                            ? pivtBusyTip
                            : !activeVerification?.passed
                              ? 'All 5 OCSF verification gates must pass before promoting'
                              : 'Promote this verified parser draft live into spool'
                        }
                      >
                        <Button
                          type="button"
                          size="sm"
                          className="h-7 text-[11.5px] shadow-none"
                          data-testid="quick-promote-draft-btn"
                          disabled={!activeVerification?.passed || promoting || actionsLockedByAi}
                          onClick={() => void handlePromoteDraft()}
                        >
                          {promoting ? (
                            <LoadingIcon variant="parse" className="w-3.5 h-3.5" strokeWidth={1.5} />
                          ) : (
                            <Rocket className="w-3.5 h-3.5" strokeWidth={1.5} />
                          )}
                          {promoting ? 'Promoting…' : 'Promote draft'}
                        </Button>
                      </span>
                      {onFinishInVrlEditor && (
                        <span
                          className={cn('inline-flex', actionsLockedByAi && 'cursor-not-allowed')}
                          title={actionsLockedByAi ? pivtBusyTip : undefined}
                        >
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            className="h-7 text-[11.5px]"
                            data-testid="quick-finish-vrl-btn"
                            disabled={actionsLockedByAi}
                            onClick={handleOpenVrlEditor}
                          >
                            <Code className="w-3.5 h-3.5" strokeWidth={1.5} />
                            Finish in VRL editor
                          </Button>
                        </span>
                      )}
                      <span
                        className={cn('inline-flex', actionsLockedByAi && 'cursor-not-allowed')}
                        title={actionsLockedByAi ? pivtBusyTip : undefined}
                      >
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-7 text-[11.5px]"
                          data-testid="quick-finish-agent-btn"
                          disabled={actionsLockedByAi}
                          onClick={() => setAgentSheetOpen(true)}
                        >
                          <Terminal className="w-3.5 h-3.5" strokeWidth={1.5} />
                          Finish with coding agent
                        </Button>
                      </span>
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
                            data-testid="quick-refine-pivt-btn"
                            disabled={actionsLockedByAi || promoting || forgeRunning}
                            onClick={() => void handleRefineWithPivt()}
                          >
                            <PivtIcon className={cn('w-3.5 h-3.5 text-primary', aiUpgrading && 'animate-spin')} />
                            {aiUpgrading ? 'Refining with pivt…' : 'Refine with pivt'}
                          </Button>
                        </span>
                      )}
                    </div>
                    {actionsLockedByAi && (
                      <div
                        data-testid="quick-pivt-busy-hint"
                        className="inline-flex items-center gap-1.5 font-mono text-[10.5px] text-muted-foreground"
                      >
                        <PivtIcon className="w-3 h-3 shrink-0 text-primary animate-spin" />
                        <span>pivt is still running. Actions unlock when it finishes.</span>
                      </div>
                    )}
                  </div>
                )}

                {/* Actions once parser is live */}
                {isParserLive && (
                  <div className="space-y-1.5 pt-0.5" data-testid="quick-live-actions">
                    <div className="flex flex-wrap items-center gap-2">
                      {canSearch && (
                        <span
                          className={cn('inline-flex', actionsLockedByAi && 'cursor-not-allowed')}
                          title={actionsLockedByAi ? pivtBusyTip : undefined}
                        >
                          {actionsLockedByAi ? (
                            <Button type="button" size="sm" className="h-7 text-[11.5px] shadow-none" disabled>
                              <Search className="w-3.5 h-3.5" strokeWidth={1.5} />
                              Search parsed events
                            </Button>
                          ) : (
                            <Button asChild size="sm" className="h-7 text-[11.5px] shadow-none">
                              <Link to={searchHref} data-testid="quick-search-parsed-link">
                                <Search className="w-3.5 h-3.5" strokeWidth={1.5} />
                                Search parsed events
                              </Link>
                            </Button>
                          )}
                        </span>
                      )}
                      <span
                        className={cn('inline-flex', actionsLockedByAi && 'cursor-not-allowed')}
                        title={actionsLockedByAi ? pivtBusyTip : undefined}
                      >
                        {actionsLockedByAi ? (
                          <Button type="button" variant="outline" size="sm" className="h-7 text-[11.5px]" disabled>
                            View log source
                          </Button>
                        ) : (
                          <Button asChild variant="outline" size="sm" className="h-7 text-[11.5px]">
                            <Link
                              to={`/ingestion/log-sources/${encodeURIComponent(sourceId)}`}
                              data-testid="quick-view-source-link"
                            >
                              View log source
                            </Link>
                          </Button>
                        )}
                      </span>
                      {canRefineWithPivt && (
                        <span
                          className={cn('inline-flex', actionsLockedByAi && 'cursor-not-allowed')}
                          title={
                            actionsLockedByAi
                              ? pivtBusyTip
                              : 'Optionally run pivt to map remaining unmapped fields (only replaces the live parser if pivt scores higher)'
                          }
                        >
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            className="h-7 text-[11.5px]"
                            data-testid="quick-refine-pivt-btn"
                            disabled={actionsLockedByAi || promoting || forgeRunning}
                            onClick={() => void handleRefineWithPivt()}
                          >
                            <PivtIcon className={cn('w-3.5 h-3.5 text-primary', aiUpgrading && 'animate-spin')} />
                            {aiUpgrading ? 'Refining with pivt…' : 'Refine with pivt'}
                          </Button>
                        </span>
                      )}
                    </div>
                    {actionsLockedByAi && (
                      <div
                        data-testid="quick-pivt-busy-hint"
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
          </div>
        )}
      </QuickStepCard>

      {/* Coding-agent handoff DetailSheet (NAN-3209) */}
      <ForgeAgentBundleSheet
        open={agentSheetOpen}
        onOpenChange={setAgentSheetOpen}
        logSourceSlug={slug || 'custom_source'}
        sourceName={name}
        logSourceId={sourceId}
        fingerprint={synthResult?.fingerprint}
        ocsfVersion={activeOcsfVersion}
        samples={capturedSamples}
        parserYaml={promoteResult?.parser_yaml ?? synthResult?.parser_yaml}
        parserVrl={promoteResult?.vrl_code ?? synthResult?.vrl_code ?? synthResult?.parser_vrl}
        verification={activeVerification}
        rejectionReason={promoteResult?.rejection_reason ?? synthResult?.rejection_reason}
        onOpenInVrlEditor={onFinishInVrlEditor ? handleOpenVrlEditor : undefined}
      />
    </div>
  );
}
