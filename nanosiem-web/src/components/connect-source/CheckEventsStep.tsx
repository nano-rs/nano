// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Pause,
  Play,
  RefreshCw,
  X,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { CodeBlock } from '@/components/ui/code-block';
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from '@/components/ui/collapsible';
import { Notice } from '@/components/ui/notice';
import { Term } from '@/components/ui/term';
import { api, type TestPullSourceResponse } from '@/lib/api';
import type {
  ConnectorTestCheck,
  ConnectorTestDiagnosis,
  ConnectorTestSampleEvent,
  TestConnectorFeedResponse,
} from '@/lib/api/connector-feeds';
import { formatCompactNumber } from '@/lib/date-utils';
import type { ConnectCatalogItem } from './catalog';
import type { ConnectDraftState } from './ConfigurePullStep';

export interface CheckEventsHeaderInfo {
  phase: 'loading' | 'success' | 'failure';
  totalCount?: number;
  parseChecked?: boolean;
}

export interface UnifiedCheckResult {
  ok: boolean;
  latencyMs: number;
  sourceType: string;
  checks: ConnectorTestCheck[];
  samples: ConnectorTestSampleEvent[];
  /** True only when the backend actually executed a VRL parser against live samples. */
  parseChecked: boolean;
  parsedCount: number;
  totalCount: number;
  newestEventAt?: string | null;
  estimatedEventsPerDay?: number | null;
  diagnosis?: ConnectorTestDiagnosis | null;
  /** True when the failure is due to API-side ambient IAM restriction (NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM). */
  ambientIamRestricted?: boolean;
  /** False on non-retryable HTTP 4xx / RBAC / rate-limit / ambient-IAM failures. */
  autoRetryAllowed: boolean;
}

/** Build the connection_config object for cloud pull test-pull / create. */
export function buildCloudPullConnectionConfig(
  item: ConnectCatalogItem,
  draft: ConnectDraftState,
): Record<string, unknown> {
  switch (item.pullProvider) {
    case 'aws_s3':
      return {
        sqs_queue_url: draft.sqsQueueUrl.trim(),
        region: draft.awsRegion.trim() || 'us-east-1',
      };
    case 'aws_sqs':
    case 'crowdstrike_fdr':
      return {
        queue_url: draft.sqsQueueUrl.trim(),
        region: draft.awsRegion.trim() || 'us-east-1',
      };
    case 'gcp_pubsub':
      return {
        project: draft.gcpProject.trim(),
        subscription: draft.gcpSubscription.trim(),
      };
    case 'azure_event_hubs':
      return {
        namespace: draft.azureNamespace.trim(),
        event_hub_name: draft.azureEventHubName.trim(),
        consumer_group: draft.azureConsumerGroup.trim() || '$Default',
        checkpoint_container: draft.azureCheckpointContainer.trim() || 'nano-checkpoints',
        ...(draft.azureCheckpointAccount.trim()
          ? { checkpoint_account: draft.azureCheckpointAccount.trim() }
          : {}),
      };
    case 'kafka':
      return {
        bootstrap_servers: draft.kafkaBootstrapServers.trim(),
        topics: draft.kafkaTopicsText
          .split(/[,\n]/)
          .map((t) => t.trim())
          .filter(Boolean),
        group_id: draft.kafkaGroupId.trim() || 'nano-siem',
      };
    default:
      return {};
  }
}

/** Build inline credential payload for cloud pull (omits external_id when blank!). */
export function buildCloudPullInlineCredential(
  item: ConnectCatalogItem,
  draft: ConnectDraftState,
): Record<string, unknown> | undefined {
  switch (item.pullProvider) {
    case 'aws_s3':
    case 'aws_sqs':
    case 'crowdstrike_fdr': {
      if (draft.awsAuthPosture === 'role') {
        const arn = draft.awsRoleArn.trim();
        if (!arn) return undefined;
        const ext = draft.awsExternalId.trim();
        return ext ? { assume_role_arn: arn, external_id: ext } : { assume_role_arn: arn };
      }
      if (draft.awsAuthPosture === 'keys') {
        return {
          access_key_id: draft.awsAccessKeyId.trim(),
          secret_access_key: draft.awsSecretAccessKey,
        };
      }
      return undefined;
    }
    case 'gcp_pubsub':
      return draft.credPosture === 'inline' && draft.gcpCredentialsJson.trim()
        ? { credentials_json: draft.gcpCredentialsJson.trim() }
        : undefined;
    case 'azure_event_hubs':
      if (draft.credPosture !== 'inline') return undefined;
      return draft.azureAuthPosture === 'connection_string'
        ? {
            connection_string: draft.azureConnectionString.trim(),
            ...(draft.azureCheckpointConnectionString.trim()
              ? { checkpoint_connection_string: draft.azureCheckpointConnectionString.trim() }
              : {}),
          }
        : {
            azure_tenant_id: draft.azureTenantId.trim(),
            azure_client_id: draft.azureClientId.trim(),
            azure_client_secret: draft.azureClientSecret,
          };
    case 'kafka':
      if (draft.credPosture === 'saved') return undefined;
      if (draft.credPosture === 'ambient') {
        return draft.kafkaTls ? { tls_enabled: true } : undefined;
      }
      return {
        ...(draft.kafkaSaslMechanism !== 'NONE'
          ? {
              sasl_mechanism: draft.kafkaSaslMechanism,
              sasl_username: draft.kafkaUsername.trim(),
              sasl_password: draft.kafkaPassword,
            }
          : {}),
        tls_enabled: draft.kafkaTls,
      };
    default:
      return undefined;
  }
}

/** Extract flat scalar preview pairs from a raw JSON event (never fabricated as OCSF). */
function extractRawPreviewFields(raw: unknown): Array<{ key: string; value: string }> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return [];
  const out: Array<{ key: string; value: string }> = [];
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (out.length >= 10) break;
    if (v === null || v === undefined) continue;
    if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
      out.push({ key: k, value: String(v) });
    } else if (typeof v === 'object' && !Array.isArray(v)) {
      for (const [subK, subV] of Object.entries(v as Record<string, unknown>)) {
        if (out.length >= 10) break;
        if (typeof subV === 'string' || typeof subV === 'number' || typeof subV === 'boolean') {
          out.push({ key: `${k}.${subK}`, value: String(subV) });
        }
      }
    }
  }
  return out;
}

const AMBIENT_IAM_ERROR_RE =
  /NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM|ambient\s+(?:aws\s+|gcp\s+|azure\s+)?(?:iam|identity|credentials)/i;
const NON_RETRYABLE_STATUSES = new Set([400, 401, 403, 404, 422, 429]);
const NON_RETRYABLE_DIAG_RE =
  /\b(?:400|401|403|404|422|429)\b|rate\s*limit|invalid\s+request|malformed|unauthorized|access[\s_-]?denied|invalid[\s_-]?(?:token|credentials|api[\s_-]?key)|forbidden/i;

function extractErrorStatus(err: unknown): number | null {
  if (err && typeof err === 'object' && 'status' in err) {
    const status = (err as { status?: unknown }).status;
    if (typeof status === 'number' && Number.isFinite(status)) return status;
  }
  const msg = err instanceof Error ? err.message : String(err);
  const m = /\bHTTP\s+(4\d{2}|5\d{2})\b/i.exec(msg);
  return m ? Number.parseInt(m[1], 10) : null;
}

function normalizeCloudPullTestResponse(
  item: ConnectCatalogItem,
  resp: TestPullSourceResponse,
): UnifiedCheckResult {
  const sourceType = item.sourceTypes[0] ?? item.pullProvider ?? 'unknown';
  const rawSamples: ConnectorTestSampleEvent[] = (resp.samples ?? []).map((line: string) => {
    let raw: unknown = line;
    try {
      raw = JSON.parse(line) as Record<string, unknown>;
    } catch {
      raw = line;
    }
    return { raw, field_mappings: [] };
  });

  if (resp.ok) {
    const sampleCount = rawSamples.length;
    return {
      ok: true,
      latencyMs: resp.latency_ms,
      sourceType,
      checks: [
        {
          id: 'connect',
          status: 'passed',
          title: `Reached ${item.vendorShort}`,
          detail: resp.latency_ms > 0 ? `Answered in ${resp.latency_ms} ms` : `Connected to ${resp.provider}`,
        },
        { id: 'auth', status: 'passed', title: 'Credentials accepted', detail: 'Read-only pull check passed' },
        {
          id: 'events',
          status: sampleCount > 0 ? 'passed' : 'skipped',
          title: sampleCount > 0 ? 'Sample events peeked' : 'Queue is currently empty',
          detail:
            sampleCount > 0
              ? resp.summary ||
                `Peeked ${sampleCount} raw sample${sampleCount === 1 ? '' : 's'} without deleting`
              : 'Queue/subscription is currently empty (0 events peeked)',
        },
        {
          id: 'parse',
          status: 'skipped',
          title: 'OCSF parsing',
          detail:
            sampleCount > 0
              ? 'Parser runs on ingest — live peek uses raw queue samples'
              : 'Waiting for first event — parser runs on ingest',
        },
      ],
      samples: rawSamples,
      parseChecked: false,
      parsedCount: 0,
      totalCount: sampleCount,
      diagnosis: null,
      autoRetryAllowed: false,
    };
  }

  const rawError = resp.error || 'Pull test returned ok=false';
  const isAmbient = AMBIENT_IAM_ERROR_RE.test(rawError);
  const autoRetryAllowed = !isAmbient && !NON_RETRYABLE_DIAG_RE.test(rawError);

  return {
    ok: false,
    latencyMs: resp.latency_ms,
    sourceType,
    checks: [
      {
        id: 'connect',
        status: 'failed',
        title: 'Connection & Access',
        detail: resp.error || 'Could not reach or authenticate with source',
      },
      { id: 'events', status: 'skipped', title: 'Events retrieved', detail: 'Blocked by failed check' },
      { id: 'parse', status: 'skipped', title: 'OCSF parsing', detail: 'Blocked by failed check' },
    ],
    samples: [],
    parseChecked: false,
    parsedCount: 0,
    totalCount: 0,
    diagnosis: {
      headline: isAmbient
        ? 'Ambient cloud identity is disabled for pull checks'
        : resp.error || 'Could not pull sample events',
      summary: isAmbient
        ? 'This deployment has NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM disabled. Both pre-flight live peeks and NanoStore pull workers require NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true (or Vector mode) to assume host, workload, managed, or cross-account role identities at runtime.'
        : resp.hint || 'Verify your queue/subscription name, region, and least-privilege pull permissions.',
      missing_permission: isAmbient ? 'NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true' : null,
      fix_steps: isAmbient
        ? [
            'Enable NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true on both the API and pull worker (or run in Vector mode) so host, workload, or IAM role credentials can pull at runtime.',
            'Or switch to explicit static credentials to verify live events now, or click "Save without live check" below to save this configuration before enabling ambient IAM.',
          ]
        : resp.hint
          ? [resp.hint, 'Confirm the target queue or bucket has the required pull permissions attached.']
          : ['Verify credentials and pull permissions, then retry.'],
      raw_error: rawError,
    },
    ambientIamRestricted: isAmbient,
    autoRetryAllowed,
  };
}

function normalizeConnectorTestResponse(resp: TestConnectorFeedResponse): UnifiedCheckResult {
  const rawErr = resp.diagnosis?.raw_error || '';
  const autoRetryAllowed = !resp.ok && !NON_RETRYABLE_DIAG_RE.test(rawErr);
  return {
    ok: resp.ok,
    latencyMs: resp.latency_ms,
    sourceType: resp.source_type,
    checks: resp.checks ?? [],
    samples: resp.sample_events ?? [],
    parseChecked: true,
    parsedCount: resp.parsed_count ?? 0,
    totalCount: resp.total_count ?? 0,
    newestEventAt: resp.newest_event_at,
    estimatedEventsPerDay: resp.estimated_events_per_day,
    diagnosis: resp.diagnosis,
    autoRetryAllowed,
  };
}

const AUTO_RETRY_SECONDS = 10;
const MAX_AUTO_RETRIES = 4;

export interface CheckEventsStepProps {
  item: ConnectCatalogItem;
  draft: ConnectDraftState;
  goingLive: boolean;
  goLiveError: string | null;
  onHeaderChange?: (info: CheckEventsHeaderInfo) => void;
  onEditSettings: () => void;
  onGoLive: (opts?: { unverifiedPeek?: boolean }) => void;
}

export function CheckEventsStep({
  item,
  draft,
  goingLive,
  goLiveError,
  onHeaderChange,
  onEditSettings,
  onGoLive,
}: CheckEventsStepProps) {
  const [testing, setTesting] = useState(true);
  const [result, setResult] = useState<UnifiedCheckResult | null>(null);
  const [eventIdx, setEventIdx] = useState(0);
  const [showAllDetections, setShowAllDetections] = useState(false);
  const [rawErrorOpen, setRawErrorOpen] = useState(false);
  const [retryCountdown, setRetryCountdown] = useState<number>(AUTO_RETRY_SECONDS);
  const [retryPaused, setRetryPaused] = useState(false);
  const [autoRetryCount, setAutoRetryCount] = useState(0);
  const abortRef = useRef<AbortController | null>(null);
  const runSeqRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      abortRef.current?.abort();
    };
  }, []);

  const runLiveCheck = useCallback(async (opts?: { isAutoRetry?: boolean }) => {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const seq = ++runSeqRef.current;
    setTesting(true);
    onHeaderChange?.({ phase: 'loading' });
    setEventIdx(0);
    setRetryCountdown(AUTO_RETRY_SECONDS);
    if (!opts?.isAutoRetry) {
      setAutoRetryCount(0);
    }

    const isStale = () => !mountedRef.current || ctrl.signal.aborted || runSeqRef.current !== seq;

    try {
      if (item.kind === 'connector' && item.connectorSlug) {
        const cleanConfig: Record<string, string> = {};
        for (const [k, v] of Object.entries(draft.connectorConfig)) {
          if (Array.isArray(v)) {
            if (v.length > 0) cleanConfig[k] = v.join(',');
          } else if (v.trim() !== '') {
            cleanConfig[k] = v.trim();
          }
        }
        const payload =
          draft.credPosture === 'saved' && draft.savedCredentialId
            ? {
                connector: item.connectorSlug,
                config: cleanConfig,
                credential_id: draft.savedCredentialId,
                max_samples: 50,
              }
            : {
                connector: item.connectorSlug,
                config: cleanConfig,
                credentials: Object.fromEntries(
                  Object.entries(draft.connectorSecrets).map(([k, v]) => [k, v.trim()]),
                ),
                max_samples: 50,
              };
        const resp = await api.connectorFeeds.test(payload, ctrl.signal);
        if (isStale()) return;
        const normalized = normalizeConnectorTestResponse(resp);
        setResult(normalized);
        onHeaderChange?.({
          phase: normalized.ok ? 'success' : 'failure',
          totalCount: normalized.totalCount,
          parseChecked: normalized.parseChecked,
        });
      } else if (item.kind === 'cloud_pull' && item.pullProvider) {
        const connectionConfig = buildCloudPullConnectionConfig(item, draft);
        const inlineCredential = buildCloudPullInlineCredential(item, draft);
        const savedId =
          (item.pullProvider === 'aws_s3' ||
          item.pullProvider === 'aws_sqs' ||
          item.pullProvider === 'crowdstrike_fdr'
            ? draft.awsAuthPosture === 'saved'
            : draft.credPosture === 'saved')
            ? draft.savedCredentialId || undefined
            : undefined;
        const resp = await api.testPullSource({
          config_type: item.pullProvider,
          connection_config: connectionConfig,
          ...(savedId ? { credential_id: savedId } : {}),
          ...(inlineCredential && !savedId ? { inline_credential: inlineCredential } : {}),
          max_samples: 12,
        });
        if (isStale()) return;
        const normalized = normalizeCloudPullTestResponse(item, resp);
        setResult(normalized);
        onHeaderChange?.({
          phase: normalized.ok ? 'success' : 'failure',
          totalCount: normalized.totalCount,
          parseChecked: normalized.parseChecked,
        });
      }
    } catch (err) {
      if (isStale()) return;
      const msg = err instanceof Error ? err.message : String(err);
      const status = extractErrorStatus(err);
      const isAmbientRestricted = AMBIENT_IAM_ERROR_RE.test(msg);
      const isRbacForbidden = !isAmbientRestricted && status === 403;
      const isNonRetryable =
        isAmbientRestricted || (status !== null && NON_RETRYABLE_STATUSES.has(status));

      setResult({
        ok: false,
        latencyMs: 0,
        sourceType: item.sourceTypes[0] ?? item.id,
        checks: [
          { id: 'connect', status: 'failed', title: 'Connection & Access', detail: msg },
        ],
        samples: [],
        parseChecked: false,
        parsedCount: 0,
        totalCount: 0,
        ambientIamRestricted: isAmbientRestricted,
        autoRetryAllowed: !isNonRetryable,
        diagnosis: {
          headline: isAmbientRestricted
            ? 'Ambient cloud identity is disabled for pull checks'
            : isRbacForbidden
              ? 'Permission denied by nano RBAC'
              : 'Live event check failed',
          summary: isAmbientRestricted
            ? 'This deployment has NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM disabled. Both pre-flight live peeks and NanoStore pull workers require NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true (or Vector mode) to assume host, workload, managed, or cross-account role identities at runtime.'
            : isRbacForbidden
              ? 'Your nano role lacks permission to run this test pull (e.g. source_configs:create, source_configs:edit, or credentials:use).'
              : msg,
          missing_permission: isAmbientRestricted
            ? 'NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true'
            : isRbacForbidden
              ? 'source_configs:create / credentials:use'
              : null,
          fix_steps: isAmbientRestricted
            ? [
                'Enable NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true on both the API and pull worker (or run in Vector mode) so host, workload, or IAM role credentials can pull at runtime.',
                'Or switch to explicit static credentials to verify live events now, or click "Save without live check" below to save this configuration before enabling ambient IAM.',
              ]
            : isRbacForbidden
              ? [
                  'Ask a nano administrator to grant source_configs:create and credentials:use to your role.',
                  'Or choose an inline credential if you lack permission to use a saved vault credential.',
                ]
              : [
                  'Verify your target URL/domain and credentials in Settings.',
                  'Confirm outbound network access from nano to the source API.',
                ],
          raw_error: msg,
        },
      });
      onHeaderChange?.({ phase: 'failure' });
    } finally {
      if (!isStale()) {
        setTesting(false);
      }
    }
  }, [item, draft, onHeaderChange]);

  useEffect(() => {
    void runLiveCheck();
  }, [runLiveCheck]);

  // Bounded, pauseable 10s auto-retry countdown ONLY on retryable failures (Screen 6)
  useEffect(() => {
    if (
      testing ||
      !result ||
      result.ok ||
      retryPaused ||
      !result.autoRetryAllowed ||
      autoRetryCount >= MAX_AUTO_RETRIES
    ) {
      return;
    }
    if (retryCountdown <= 0) {
      setAutoRetryCount((c) => c + 1);
      void runLiveCheck({ isAutoRetry: true });
      return;
    }
    const timer = window.setTimeout(() => {
      setRetryCountdown((prev) => prev - 1);
    }, 1000);
    return () => window.clearTimeout(timer);
  }, [testing, result, retryPaused, retryCountdown, autoRetryCount, runLiveCheck]);

  const previewSourceTypes = useMemo(() => {
    const out = new Set<string>(item.sourceTypes);
    if (result?.sourceType) out.add(result.sourceType);
    return Array.from(out).filter(Boolean);
  }, [item.sourceTypes, result?.sourceType]);

  const dependentsQuery = useQuery({
    queryKey: ['log-sources', 'dependents-preview', previewSourceTypes.join(',')],
    queryFn: () => api.previewLogSourceDependents(previewSourceTypes),
    enabled: previewSourceTypes.length > 0,
    staleTime: 60_000,
    retry: 0,
  });

  const currentSample = result?.samples[eventIdx] ?? null;
  const rawSampleJson = useMemo(() => {
    if (!currentSample) return '';
    if (typeof currentSample.raw === 'string') {
      try {
        return JSON.stringify(JSON.parse(currentSample.raw), null, 2);
      } catch {
        return currentSample.raw;
      }
    }
    try {
      return JSON.stringify(currentSample.raw, null, 2);
    } catch {
      return String(currentSample.raw);
    }
  }, [currentSample]);

  const checksCard = result ? (
    <section
      className="rounded-lg border border-border bg-card/70 p-5 space-y-4"
      data-testid="connect-check-list"
    >
      <h2 className="text-[14px] font-semibold text-foreground">Checks</h2>
      <ul className="space-y-3.5">
        {result.checks.map((chk) => (
          <li key={chk.id} className="flex items-start gap-3">
            {chk.status === 'passed' ? (
              <Check className="h-4 w-4 shrink-0 text-success mt-0.5" strokeWidth={2.2} />
            ) : chk.status === 'failed' ? (
              <X className="h-4 w-4 shrink-0 text-destructive mt-0.5" strokeWidth={2.2} />
            ) : (
              <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-muted-foreground/50 mx-1" />
            )}
            <div className="min-w-0 flex-1">
              <div className="text-[13px] text-foreground leading-snug">{chk.title}</div>
              <div className="text-[12px] text-muted-foreground leading-snug break-words mt-0.5">
                {chk.detail}
              </div>
            </div>
          </li>
        ))}
      </ul>
    </section>
  ) : null;

  const detections = dependentsQuery.data?.detections ?? [];
  const savedSearches = dependentsQuery.data?.saved_searches ?? [];
  const detectionCount = dependentsQuery.data?.detection_count ?? 0;
  const savedSearchCount = dependentsQuery.data?.saved_search_count ?? 0;
  const visibleDetections = showAllDetections ? detections : detections.slice(0, 3);

  return (
    <div className="space-y-8" data-testid="connect-step-check">
      {/* Live testing in-progress state */}
      {testing && (
        <div
          data-testid="connect-check-loading"
          className="flex items-center gap-3.5 rounded-lg border border-border bg-card/70 px-5 py-7"
        >
          <LoadingIcon variant="tail" className="h-5 w-5 text-primary shrink-0" />
          <div className="min-w-0">
            <div className="text-[13.5px] font-medium text-foreground">
              Checking real events from {item.name}…
            </div>
            <div className="mt-0.5 text-[12.5px] text-muted-foreground">
              {item.kind === 'connector'
                ? 'Connecting read-only, authenticating, pulling live samples, and checking OCSF fields. Nothing is saved yet.'
                : 'Connecting read-only, authenticating, and peeking live samples without deleting messages. Nothing is saved yet.'}
            </div>
          </div>
        </div>
      )}

      {/* FAILURE STATE (Screen 6) — 2-column layout matching Screen 4 restraint */}
      {!testing && result && !result.ok && (
        <div
          className="grid grid-cols-1 gap-8 lg:grid-cols-[1.25fr_0.75fr] items-start"
          data-testid="connect-check-failure"
        >
          <div className="space-y-4 min-w-0">
            <div className="rounded-lg border border-destructive/40 bg-destructive/[0.04] p-5 space-y-4">
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <AlertTriangle className="h-4 w-4 shrink-0 text-destructive" strokeWidth={1.75} />
                  <h2 className="text-[14px] font-semibold text-foreground">
                    {result.diagnosis?.headline || 'Connection check failed'}
                  </h2>
                  {result.diagnosis?.missing_permission && (
                    <span
                      data-testid="connect-missing-permission"
                      className="rounded-sm border border-warning/40 bg-warning/10 px-1.5 py-0.5 font-mono text-[11px] text-warning"
                    >
                      Missing: {result.diagnosis.missing_permission}
                    </span>
                  )}
                </div>
                {result.diagnosis?.summary && (
                  <p className="text-[13px] text-foreground/85 leading-relaxed">
                    {result.diagnosis.summary}
                  </p>
                )}
              </div>

              {result.diagnosis && result.diagnosis.fix_steps.length > 0 && (
                <div className="space-y-2 border-t border-border/70 pt-3.5">
                  <div className="text-[12.5px] font-medium text-foreground">How to fix this</div>
                  <ol className="list-decimal pl-5 space-y-1.5 text-[12.5px] text-muted-foreground">
                    {result.diagnosis.fix_steps.map((step, i) => (
                      <li key={i} className="pl-1">{step}</li>
                    ))}
                  </ol>
                </div>
              )}

              {/* Bounded auto-retry countdown bar */}
              <div
                data-testid="connect-auto-retry-bar"
                className="flex flex-wrap items-center justify-between gap-2 border-t border-border/70 pt-3.5"
              >
                <span className="font-mono text-[12px] text-muted-foreground tabular-nums">
                  {!result.autoRetryAllowed
                    ? 'Auto-retry disabled for this error — edit settings or retry manually'
                    : autoRetryCount >= MAX_AUTO_RETRIES
                      ? `Auto-retry stopped after ${MAX_AUTO_RETRIES} attempts`
                      : retryPaused
                        ? 'Auto-retry paused'
                        : `Retrying in ${retryCountdown}s… (${autoRetryCount + 1}/${MAX_AUTO_RETRIES})`}
                </span>
                <div className="flex items-center gap-2">
                  {result.autoRetryAllowed && autoRetryCount < MAX_AUTO_RETRIES && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-8 gap-1.5 px-2.5 text-[12px]"
                      onClick={() => setRetryPaused((p) => !p)}
                      data-testid="connect-retry-pause-toggle"
                    >
                      {retryPaused ? (
                        <>
                          <Play className="h-3 w-3" strokeWidth={1.5} />
                          Resume
                        </>
                      ) : (
                        <>
                          <Pause className="h-3 w-3" strokeWidth={1.5} />
                          Pause
                        </>
                      )}
                    </Button>
                  )}
                  <Button
                    type="button"
                    size="sm"
                    className="h-8 gap-1.5 px-3 text-[12px]"
                    onClick={() => void runLiveCheck()}
                    data-testid="connect-retry-now-btn"
                  >
                    <RefreshCw className="h-3 w-3" strokeWidth={1.5} />
                    Retry now
                  </Button>
                </div>
              </div>
            </div>

            {/* Collapsible raw error inside CodeBlock */}
            {result.diagnosis?.raw_error && (
              <Collapsible open={rawErrorOpen} onOpenChange={setRawErrorOpen}>
                <div className="rounded-lg border border-border bg-card/50">
                  <CollapsibleTrigger asChild>
                    <button
                      type="button"
                      data-testid="connect-raw-error-toggle"
                      className="flex w-full items-center justify-between px-4 py-2.5 text-[12.5px] font-medium text-muted-foreground hover:text-foreground transition-colors"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        {rawErrorOpen ? (
                          <ChevronDown className="h-3.5 w-3.5" strokeWidth={1.5} />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.5} />
                        )}
                        Raw error output
                      </span>
                      <span className="font-mono text-[11px]">Diagnostic log</span>
                    </button>
                  </CollapsibleTrigger>
                  <CollapsibleContent className="border-t border-border p-3.5">
                    <CodeBlock
                      code={result.diagnosis.raw_error}
                      language="text"
                      copyable
                      maxHeight={220}
                    />
                  </CollapsibleContent>
                </div>
              </Collapsible>
            )}
          </div>

          <aside className="min-w-0 space-y-5">{checksCard}</aside>
        </div>
      )}

      {/* SUCCESS STATE (Screen 4) — exact 2-column layout matching 4-check-real-events.png */}
      {!testing && result && result.ok && (
        <div
          className="grid grid-cols-1 gap-8 lg:grid-cols-[1.25fr_0.75fr] items-start"
          data-testid="connect-check-success"
        >
          {/* Left column: How one event will look + raw sample + flat field table */}
          <div className="space-y-4 min-w-0">
            {result.samples.length === 0 ? (
              <div className="rounded-lg border border-border bg-card/70 p-6 space-y-1.5">
                <h2 className="text-[14px] font-semibold text-foreground">
                  {item.kind === 'connector'
                    ? 'Connection verified — no matching events returned yet'
                    : 'Connection verified — queue is currently empty (0 events peeked)'}
                </h2>
                <p className="text-[13px] text-muted-foreground leading-relaxed">
                  Credentials and connectivity checked out cleanly. You can go live now and nano will start ingesting as soon as events arrive.
                </p>
              </div>
            ) : currentSample ? (
              <section className="space-y-4 min-w-0">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h2 className="text-[14px] font-semibold text-foreground">
                    How one event will look
                  </h2>
                  <div className="flex items-center gap-2">
                    <span
                      data-testid="connect-event-pager-label"
                      className="text-[12.5px] text-muted-foreground tabular-nums"
                    >
                      Event {eventIdx + 1} of {result.samples.length}
                    </span>
                    {result.samples.length > 1 && (
                      <div className="flex items-center gap-1.5">
                        {eventIdx > 0 && (
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            className="h-8 px-3 text-[12.5px]"
                            onClick={() => setEventIdx((i) => Math.max(0, i - 1))}
                            data-testid="connect-event-prev"
                          >
                            Prev
                          </Button>
                        )}
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-8 px-3 text-[12.5px]"
                          disabled={eventIdx >= result.samples.length - 1}
                          onClick={() =>
                            setEventIdx((i) => Math.min(result.samples.length - 1, i + 1))
                          }
                          data-testid="connect-event-next"
                        >
                          Next
                        </Button>
                      </div>
                    )}
                  </div>
                </div>

                <CodeBlock
                  code={rawSampleJson}
                  language="json"
                  copyable
                  maxHeight={260}
                />

                {!result.parseChecked ? (
                  (() => {
                    const rawPairs = extractRawPreviewFields(currentSample.raw);
                    return rawPairs.length > 0 ? (
                      <div className="overflow-x-auto">
                        <table
                          className="w-full table-fixed text-[12.5px]"
                          data-testid="connect-raw-fields-table"
                        >
                          <thead>
                            <tr className="border-b border-border text-left text-[12px] text-muted-foreground">
                              <th className="py-2 pr-4 font-normal w-[42%]">
                                In {item.vendorShort} (raw peek)
                              </th>
                              <th className="py-2 font-normal">This event</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-border/60 font-mono text-[12px]">
                            {rawPairs.map((pair) => (
                              <tr key={pair.key}>
                                <td className="py-2.5 pr-4 text-muted-foreground truncate" title={pair.key}>
                                  {pair.key}
                                </td>
                                <td className="py-2.5 text-foreground break-words">
                                  {pair.value}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <p className="text-[12.5px] text-muted-foreground">
                        Raw sample retrieved cleanly. <Term id="ocsf">OCSF</Term> normalization runs on ingest once this source goes live.
                      </p>
                    );
                  })()
                ) : currentSample.parse_error ? (
                  <Notice tone="warning">{currentSample.parse_error}</Notice>
                ) : currentSample.field_mappings.length > 0 ? (
                  <div className="overflow-x-auto">
                    <table
                      className="w-full table-fixed text-[12.5px]"
                      data-testid="connect-field-mappings-table"
                    >
                      <thead>
                        <tr className="border-b border-border text-left text-[12px] text-muted-foreground">
                          <th className="py-2 pr-4 font-normal w-[38%]">In {item.vendorShort}</th>
                          <th className="py-2 pr-4 font-normal w-[27%]">In nano</th>
                          <th className="py-2 font-normal w-[35%]">This event</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/60 font-mono text-[12px]">
                        {currentSample.field_mappings.map((m, idx) => (
                          <tr key={`${m.source_field}-${m.nano_field}-${idx}`}>
                            <td className="py-2.5 pr-4 text-muted-foreground truncate" title={m.source_field}>
                              {m.source_field}
                            </td>
                            <td className="py-2.5 pr-4 text-foreground truncate" title={m.nano_field}>
                              {m.nano_field}
                            </td>
                            <td className="py-2.5 text-foreground break-words">
                              {m.value}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="text-[12.5px] text-muted-foreground">
                    Live event retrieved cleanly. Normalized <Term id="ocsf">OCSF</Term> fields populate as events ingest.
                  </p>
                )}
              </section>
            ) : null}
          </div>

          {/* Right column: Checks stacked above What going live gets you */}
          <aside className="space-y-5 min-w-0">
            {checksCard}

            <section
              className="rounded-lg border border-border bg-card/70 p-5 space-y-3.5"
              data-testid="connect-unlocked-dependents"
            >
              <h2 className="text-[14px] font-semibold text-foreground">
                What going live gets you
              </h2>

              {dependentsQuery.isLoading ? (
                <p className="text-[12.5px] text-muted-foreground">
                  Checking detections in your library…
                </p>
              ) : detectionCount > 0 || savedSearchCount > 0 ? (
                <div className="space-y-2.5">
                  {detectionCount > 0 && (
                    <>
                      <p className="text-[13px] text-muted-foreground">
                        {detectionCount} {detectionCount === 1 ? 'detection' : 'detections'} in your library start working:
                      </p>
                      <ul className="list-disc pl-5 space-y-1.5 text-[13px] text-foreground">
                        {visibleDetections.map((det) => (
                          <li key={det.id}>{det.name}</li>
                        ))}
                      </ul>
                      {detections.length > 3 && (
                        <button
                          type="button"
                          onClick={() => setShowAllDetections((prev) => !prev)}
                          className="text-[12.5px] font-medium text-primary hover:underline"
                        >
                          {showAllDetections ? 'Show fewer' : `See all ${detectionCount}`}
                        </button>
                      )}
                    </>
                  )}
                  {savedSearches.length > 0 && (
                    <p className="text-[12.5px] text-muted-foreground">
                      Plus {savedSearchCount} saved {savedSearchCount === 1 ? 'search' : 'searches'} (
                      {savedSearches
                        .slice(0, 2)
                        .map((s) => s.name)
                        .join(', ')}
                      ).
                    </p>
                  )}
                </div>
              ) : (
                <p className="text-[13px] text-muted-foreground leading-relaxed">
                  Events are normalized to <Term id="ocsf">OCSF</Term> under{' '}
                  <span className="font-mono text-foreground">{result.sourceType}</span> and become searchable immediately.
                </p>
              )}

              <p className="border-t border-border/70 pt-3.5 text-[12.5px] text-muted-foreground">
                {result.estimatedEventsPerDay != null
                  ? `Expect about ${formatCompactNumber(result.estimatedEventsPerDay)} events a day.`
                  : 'Normal hourly volume band is learned over the first 3 days.'}
              </p>
            </section>
          </aside>
        </div>
      )}

      {goLiveError && (
        <Notice tone="danger" role="alert">
          {goLiveError}
        </Notice>
      )}

      {/* Clean bottom bar matching Screen 4 */}
      <footer className="flex items-center justify-between gap-3 border-t border-border pt-5">
        <button
          type="button"
          onClick={onEditSettings}
          disabled={goingLive}
          data-testid="connect-edit-settings-btn"
          className="h-9 px-1 text-[13px] font-medium text-muted-foreground hover:text-foreground disabled:opacity-50 transition-colors"
        >
          Back
        </button>

        <div className="flex items-center gap-2.5">
          {!testing && result?.ok && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-9 px-3.5 text-[13px] font-medium"
              onClick={() => void runLiveCheck()}
              disabled={goingLive}
            >
              Re-check
            </Button>
          )}
          {!testing && !result?.ok && result?.ambientIamRestricted && item.kind === 'cloud_pull' && (
            <Button
              type="button"
              size="sm"
              className="h-9 gap-1.5 px-4 text-[13px] font-medium"
              disabled={goingLive}
              onClick={() => onGoLive({ unverifiedPeek: true })}
              data-testid="connect-go-live-without-peek-btn"
            >
              {goingLive && <LoadingIcon variant="parse" className="h-3.5 w-3.5" />}
              {goingLive ? 'Saving…' : 'Save without live check'}
            </Button>
          )}
          {!testing && result?.ok && (
            <Button
              type="button"
              size="sm"
              className="h-9 gap-1.5 px-4 text-[13px] font-medium"
              disabled={goingLive}
              onClick={() => onGoLive()}
              data-testid="connect-go-live-btn"
            >
              {goingLive && <LoadingIcon variant="parse" className="h-3.5 w-3.5" />}
              {goingLive ? 'Going live…' : 'Go live'}
            </Button>
          )}
        </div>
      </footer>
    </div>
  );
}
