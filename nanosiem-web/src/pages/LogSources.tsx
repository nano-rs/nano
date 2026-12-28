// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ArrowLeft,
  EyeOff,
  History,
  MoreHorizontal,
  Network,
  PauseCircle,
  PlayCircle,
  Rss,
  Trash2,
  Wrench,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { Button } from '@/components/ui/button';
import { InfoTip } from '@/components/ui/info-tip';
import {
  InspectorCard,
  InspectorFactGrid,
  InspectorField,
  MasterDetailLayout,
} from '@/components/ui/inspector-card';
import { StatusText } from '@/components/ui/status-text';
import { LoadErrorBanner } from '@/components/ui/load-error-banner';
import { Input } from '@/components/ui/input';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Notice } from '@/components/ui/notice';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { DeliveryAttentionBadge } from '@/components/log-sources/DeliveryAttentionBadge';
import { useDeployJob } from '@/hooks/use-deploy-job';
import { isTerminal, phaseLabel, stateLabel } from '@/lib/deploy-job';
import { deliveryAttentionBySource, type DeliveryAttention } from '@/lib/delivery-attention';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';
import {
  useDeleteLogSource,
  useDeployLogSource,
  useLogSources,
  useToggleLogSource,
  useUndeployLogSource,
} from '@/hooks/use-api';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/contexts/AuthContext';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import { findAssociatedRoutingRules } from '@/lib/log-source-routing-rules';
import { api } from '@/lib/api';
import { toastDeployResult } from '@/lib/deploy-delivery';
import type { LogSource } from '@/lib/api';
import { LogSourcesPageShell } from '@/components/add-data/LogSourcesPageShell';
import { ADD_DATA_PATH } from '@/lib/add-data-sources';
import { INGEST_CREDENTIALS_PATH } from '@/lib/ingestion-paths';
import { formatCompactNumber, formatRelativeCompact, formatUTCCompact } from '@/lib/date-utils';
import {
  hasLiveNonPassthroughParser,
  logSourceSlugLabel,
  receivingWithoutParser,
  safeNonBlankLogSourceName,
} from '@/lib/log-source-lanes';
import { NeedsYouSection, type NeedsYouAction, type NeedsYouItem } from '@/components/log-sources/NeedsYouSection';
import { SourceSparkline } from '@/components/log-sources/SourceSparkline';
import {
  ConvertUnassignedDialog,
  type ConvertUnassignedTarget,
} from '@/components/log-sources/ConvertUnassignedDialog';
import { EtchRevisionsSheet } from '@/components/parser/EtchRevisionsSheet';
import { OcsfForgePanel } from '@/components/parser/OcsfForgePanel';
import { logSourceEtchSlugs, matchesEtchSource } from '@/components/parser/etch-matching';
import { DEFAULT_DRIFT_POLICY, isDrifted } from '@/components/parser/forge-utils';
import {
  formatForgeProviderSummary,
  type ForgeDriftPolicy,
  type ParserDriftSnapshot,
  type QuarantinedFingerprintEntry,
} from '@/lib/api/parsers-forge';
import { sourceInventoryAccess } from '@/components/repositories/repository-action-policy';
import {
  addFeedSessionAbilities,
  resumeHref,
  useMyAddFeedSessions,
} from '@/components/add-data/add-feed-session-links';
import { addFeedSessionsApi } from '@/components/add-data/use-add-feed-autosave';
import { isResumable, STAGE_LABEL } from '@/lib/add-feed-session';
import {
  ADD_FEED_SESSIONS_QUERY_KEY,
  type AddFeedSessionSummary,
} from '@/lib/api/add-feed-sessions';
import {
  CONNECT_STATE_LABEL,
  CONNECT_STATUS_QUERY_KEY,
  UNASSIGNED_SOURCES_QUERY_KEY,
  type LogSourceConnectStatus,
  type SmartSourceHealthState,
  type UnassignedSourcesResponse,
} from '@/lib/api/log-source-connect';
import { logSourceTransportLabel } from '@/lib/log-source-transports';
import { cn } from '@/lib/utils';
import { descriptionSummary } from '@/lib/description-summary';
import { Term } from '@/components/ui/term';
import { Empty } from '@/components/ui/empty';

const CONNECT_SOURCE_PATH = '/ingestion/log-sources/connect';

type DerivedStatus = 'deployed' | 'ready' | 'paused' | 'draft';
type PartitionBucket = 'receiving' | 'quiet' | 'never_sent' | 'paused';
type FilterId =
  | 'all'
  | PartitionBucket
  | 'warn'
  | 'drifted'
  | 'deployed'
  | 'ready'
  | 'draft';

interface MatchedDriftInfo {
  snapshot: ParserDriftSnapshot;
  drifted: boolean;
}

interface MergedEtchParser {
  parserName: string;
  sourceType: string;
  revision: number;
  status: string;
  fingerprints: string[];
  updatedLabel: string;
  updatedTitle: string;
  drift: MatchedDriftInfo | null;
}

function parseFilterParam(raw: string | null): FilterId {
  if (
    raw === 'receiving' ||
    raw === 'quiet' ||
    raw === 'never_sent' ||
    raw === 'paused' ||
    raw === 'warn' ||
    raw === 'drifted' ||
    raw === 'deployed' ||
    raw === 'ready' ||
    raw === 'draft'
  ) {
    return raw;
  }
  return 'all';
}

/**
 * Mutually-exclusive health partition bucket for each source so primary filter
 * pill counts (`Receiving + Quiet + Never sent + Paused`) ALWAYS sum cleanly to `All`.
 */
function derivePartitionBucket(
  ls: LogSource,
  connect?: LogSourceConnectStatus,
): PartitionBucket {
  if (!ls.enabled || connect?.enabled === false) return 'paused';
  const hs = connect?.health_state;
  if (hs === 'receiving' || hs === 'volume_dropped' || hs === 'not_parsed') {
    return 'receiving';
  }
  if (hs === 'quiet_normal' || hs === 'silent_unexpected') {
    return 'quiet';
  }
  if (hs === 'never_sent') {
    return 'never_sent';
  }
  if (connect) {
    if (
      connect.events_24h > 0 ||
      connect.state === 'receiving' ||
      connect.state === 'receiving_unparsed'
    ) {
      return 'receiving';
    }
    if (connect.state === 'no_recent_data' || Boolean(connect.last_seen)) {
      return 'quiet';
    }
    return 'never_sent';
  }
  return 'never_sent';
}

const MONTHS_SHORT = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'] as const;

function formatLastEvent(iso?: string | null): string {
  if (!iso) return 'Never';
  const ts = new Date(iso).getTime();
  if (!Number.isFinite(ts)) return '-';
  const diffSec = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (diffSec < 60) return 'now';
  if (diffSec < 3600) return `${Math.round(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.round(diffSec / 3600)}h ago`;
  if (diffSec < 7 * 86400) return `${Math.round(diffSec / 86400)}d ago`;
  const d = new Date(ts);
  return `${MONTHS_SHORT[d.getUTCMonth()]} ${d.getUTCDate()}`;
}

function truncateSamplePreview(raw: string, maxChars = 140): string {
  const single = raw.replace(/\s+/g, ' ').trim();
  return single.length <= maxChars ? single : `${single.slice(0, maxChars - 1)}…`;
}

function smartStatePresentation(
  ls: LogSource,
  connect?: LogSourceConnectStatus,
): { label: string; tone: 'success' | 'warning' | 'danger' | 'neutral'; key: SmartSourceHealthState | 'paused' | 'draft' | 'fallback' } | null {
  if (!ls.enabled || connect?.enabled === false) {
    return { label: 'Paused', tone: 'neutral', key: 'paused' };
  }
  if (!connect) return null;
  if (connect.health_state) {
    switch (connect.health_state) {
      case 'receiving':
        return { label: 'Receiving', tone: 'success', key: 'receiving' };
      case 'volume_dropped':
        return { label: 'Volume dropped', tone: 'warning', key: 'volume_dropped' };
      case 'silent_unexpected':
        return { label: 'Silent, trace delivery', tone: 'danger', key: 'silent_unexpected' };
      case 'quiet_normal':
        return { label: 'Quiet, normal here', tone: 'neutral', key: 'quiet_normal' };
      case 'never_sent':
        return { label: 'Never sent', tone: 'neutral', key: 'never_sent' };
      case 'not_parsed':
        return {
          label: hasLiveNonPassthroughParser(ls) ? 'Low parse rate' : 'Finish the parser',
          tone: 'warning',
          key: 'not_parsed',
        };
    }
  }
  switch (connect.state) {
    case 'receiving':
      return { label: 'Receiving', tone: 'success', key: 'receiving' };
    case 'receiving_unparsed':
      return { label: 'Finish the parser', tone: 'warning', key: 'not_parsed' };
    case 'no_recent_data':
      return { label: 'Silent, trace delivery', tone: 'warning', key: 'silent_unexpected' };
    case 'awaiting_data':
      return { label: 'Never sent', tone: 'neutral', key: 'never_sent' };
    case 'disabled':
      return { label: 'Paused', tone: 'neutral', key: 'paused' };
  }
}

function formatRatePerMin(rate: number): string {
  if (!Number.isFinite(rate) || rate <= 0) return '0 /min';
  if (rate >= 1000) return `${formatCompactNumber(Math.round(rate))} /min`;
  if (rate >= 10) return `${Math.round(rate).toLocaleString()} /min`;
  return `${rate.toFixed(1)} /min`;
}

function formatParsedPct(parsedPct: number | null | undefined, notParsed: boolean): { text: string; tone: 'success' | 'warning' | 'danger' | 'neutral' } {
  if (parsedPct != null && Number.isFinite(parsedPct)) {
    const rounded = parsedPct >= 99.95 ? '100%' : `${parsedPct.toFixed(1)}%`;
    const tone = parsedPct < 80 ? 'danger' : parsedPct < 95 ? 'warning' : 'success';
    return { text: rounded, tone };
  }
  if (notParsed) return { text: '0%', tone: 'warning' };
  return { text: '-', tone: 'neutral' };
}

function pctLabel(ratio: number): string {
  if (!Number.isFinite(ratio)) return '0%';
  return `${Math.round(ratio * 100)}%`;
}

function driftReasonText(snap: ParserDriftSnapshot, policy: ForgeDriftPolicy): string {
  if (snap.fallback_ratio > policy.max_fallback_ratio) {
    return `Drifted (${pctLabel(snap.fallback_ratio)} fallback)`;
  }
  if (snap.unmapped_spike_ratio > policy.max_unmapped_spike_ratio) {
    return `Drifted (${pctLabel(snap.unmapped_spike_ratio)} unmapped spike)`;
  }
  return 'Drifted';
}

function deriveStatus(ls: LogSource): DerivedStatus {
  // NAN-1920: a wizard draft (never deployed, still being built) is the most
  // fundamental state — it takes precedence over enabled/deployed derivation.
  if (ls.lifecycle_status === 'draft') return 'draft';
  if (!ls.enabled) return 'paused';
  if (ls.deployed) return 'deployed';
  return 'ready';
}

export function derivePendingDeploy(ls: LogSource): boolean {
  const effectiveUpdatedAt = ls.pipeline_updated_at ?? ls.updated_at;
  if (!ls.deployed || !ls.deployed_at || !effectiveUpdatedAt) return false;
  return new Date(effectiveUpdatedAt) > new Date(ls.deployed_at);
}

function formatApproxEps(events24h: number): string {
  const eps = events24h / 86_400;
  if (eps >= 100) return `${Math.round(eps).toLocaleString()} eps`;
  if (eps >= 1) return `${eps.toFixed(1)} eps`;
  if (eps > 0) return `${eps.toFixed(2)} eps`;
  return '0 eps';
}

function LogSourceInspectorCard({
  source,
  connect,
  attention,
  savedSession,
  driftInfo,
  matchedParser,
  canEdit,
  canDeploy,
  canDelete,
  canViewParsers,
  onClose,
  onToggle,
  onDeploy,
  onUndeploy,
  onDelete,
  onInspectFull,
}: {
  source: LogSource;
  connect?: LogSourceConnectStatus;
  attention?: DeliveryAttention[];
  savedSession?: AddFeedSessionSummary;
  driftInfo?: MatchedDriftInfo;
  matchedParser?: MergedEtchParser;
  canEdit: boolean;
  canDeploy: boolean;
  canDelete: boolean;
  canViewParsers: boolean;
  onClose: () => void;
  onToggle: (ls: LogSource) => void;
  onDeploy: (ls: LogSource) => void;
  onUndeploy: (ls: LogSource) => void;
  onDelete: (ls: LogSource) => void;
  onInspectFull: () => void;
}) {
  const status = deriveStatus(source);
  const notParsed = receivingWithoutParser(source, connect);
  const transportLabel = logSourceTransportLabel(source);
  const summaryText = source.description ? descriptionSummary(source.description) : '';
  const lastError = source.validation_error || attention?.[0]?.reason || null;
  const vendorProduct = [source.vendor, source.product].filter(Boolean).join(' / ');
  const draftSetupHref = savedSession
    ? resumeHref(savedSession)
    : `/ingestion/log-sources/new?source_id=${encodeURIComponent(source.id)}&stage_hint=${connect && connect.events_24h > 0 ? 'parse' : 'connect'}`;
  const healthLabel = connect
    ? CONNECT_STATE_LABEL[connect.state]
    : status === 'deployed'
      ? 'Deployed'
      : status === 'ready'
        ? 'Ready'
        : status === 'paused'
          ? 'Paused'
          : 'Draft';

  const showQuickConfigure = canEdit && status !== 'draft';
  const showQuickDeploy = canDeploy && status !== 'draft' && (source.deployed || source.validated);
  const showEtchAction = canViewParsers && status !== 'draft' && Boolean(driftInfo?.drifted || matchedParser);
  const hasActions = (status === 'draft' && canEdit) || showQuickConfigure || showQuickDeploy || showEtchAction || canDelete;

  return (
    <InspectorCard
      title={source.name}
      titleTooltip={source.name}
      badge={
        <StatusBadge
          notParsed={notParsed}
          status={status}
          validated={source.validated}
          validationError={source.validation_error}
          stale={connect?.state === 'no_recent_data'}
        />
      }
      subtitle={summaryText ? <span className="line-clamp-2">{summaryText}</span> : undefined}
      onClose={onClose}
      closeTestId="log-source-inspector-close"
      onInspectFull={onInspectFull}
      inspectFullTestId="log-source-inspect-full-btn"
      data-testid="log-source-inspector-card"
      actions={
        hasActions ? (
          <>
            {status === 'draft' && canEdit && (
              <Button asChild size="sm" variant="outline" className="h-8 flex-1 text-[12px]">
                <Link to={draftSetupHref} data-testid="log-source-inspector-setup-link">
                  Finish setup
                </Link>
              </Button>
            )}
            {showQuickConfigure && (
              <Button asChild size="sm" variant="outline" className="h-8 flex-1 text-[12px]">
                <Link
                  to={`/ingestion/log-sources/${encodeURIComponent(source.id)}`}
                  data-testid="log-source-inspector-configure-link"
                >
                  Configure
                </Link>
              </Button>
            )}
            {showEtchAction && (
              <Button asChild size="sm" variant="outline" className="h-8 flex-1 text-[12px]">
                <Link
                  to={`/ingestion/log-sources/${encodeURIComponent(source.id)}?tab=forge`}
                  data-testid="log-source-inspector-etch-link"
                >
                  {driftInfo?.drifted ? 'Repair drift' : 'Open etch'}
                </Link>
              </Button>
            )}
            {showQuickDeploy &&
              (source.deployed ? (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  data-testid="log-source-inspector-undeploy-btn"
                  onClick={() => onUndeploy(source)}
                  className="h-8 flex-1 text-[12px] text-warning hover:bg-warning/10 hover:text-warning"
                >
                  Undeploy
                </Button>
              ) : (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  data-testid="log-source-inspector-deploy-btn"
                  onClick={() => onDeploy(source)}
                  className="h-8 flex-1 text-[12px]"
                >
                  Deploy
                </Button>
              ))}
            {canEdit && status !== 'draft' && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => onToggle(source)}
                className="h-8 flex-1 text-[12px]"
              >
                {source.enabled ? 'Pause' : 'Resume'}
              </Button>
            )}
            {canDelete && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => onDelete(source)}
                className="h-8 text-[12px] text-destructive hover:bg-destructive/10 hover:text-destructive"
                aria-label={`Delete ${source.name}`}
              >
                <Trash2 className="w-3.5 h-3.5" strokeWidth={1.5} />
              </Button>
            )}
          </>
        ) : undefined
      }
    >
      <InspectorFactGrid>
        <InspectorField
          label="Source type"
          mono
          truncate
          title={`${source.source_type} (${transportLabel})`}
          valueTestId="log-source-inspector-type"
          value={
            <span className="inline-flex flex-wrap items-baseline gap-1.5">
              <span>{source.source_type}</span>
              {transportLabel && transportLabel !== source.source_type && (
                <span className="text-[11px] text-muted-foreground">({transportLabel})</span>
              )}
            </span>
          }
        />
        <InspectorField
          label="Health"
          valueTestId="log-source-inspector-health"
          value={
            <span className="inline-flex items-center gap-1.5">
              {connect && (
                <span
                  aria-hidden="true"
                  className={cn(
                    'h-1.5 w-1.5 shrink-0 rounded-full',
                    INGEST_HEALTH_DOT[connect.state] ?? 'bg-muted-foreground/40',
                  )}
                />
              )}
              <span>{healthLabel}</span>
            </span>
          }
        />
        <InspectorField
          label="Volume (24h)"
          mono
          valueTestId="log-source-inspector-volume"
          value={
            connect
              ? `${formatCompactNumber(connect.events_24h)} ev (${formatApproxEps(connect.events_24h)})`
              : '-'
          }
        />
        <InspectorField
          label="Last seen"
          tabular={Boolean(connect?.last_seen)}
          title={connect?.last_seen ?? undefined}
          value={
            connect?.last_seen ? formatRelativeCompact(connect.last_seen) : 'Waiting for first event'
          }
        />
        <InspectorField
          hidden={!vendorProduct}
          label="Vendor"
          truncate
          title={vendorProduct}
          value={vendorProduct}
        />
        <InspectorField
          hidden={!driftInfo && !matchedParser}
          label="Etch parser"
          valueTestId="log-source-inspector-etch"
          value={
            <div className="min-w-0">
              {matchedParser && (
                <div className="font-mono text-[11.5px] truncate" title={matchedParser.parserName}>
                  {matchedParser.parserName} (v{matchedParser.revision})
                </div>
              )}
              {driftInfo && (
                <StatusText tone={driftInfo.drifted ? 'warning' : 'success'}>
                  {driftInfo.drifted ? 'Drifted' : 'Healthy'}
                </StatusText>
              )}
            </div>
          }
        />
        <InspectorField
          label="Enabled"
          value={source.enabled ? 'Enabled' : 'Disabled'}
        />
        <InspectorField
          label="Last error"
          align="start"
          valueTestId="log-source-inspector-error"
          valueClassName={lastError ? 'break-words text-warning' : 'text-muted-foreground'}
          value={lastError ?? 'None'}
        />
      </InspectorFactGrid>
    </InspectorCard>
  );
}


export function LogSources() {
  useDocumentTitle('Sources');
  const { toast } = useToast();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { hasPermission, user } = useAuth();

  const canViewLogSources = hasPermission('log_sources:view');
  const canViewParsers = hasPermission('parsers:view');
  const canCreateParsers = hasPermission('parsers:create');
  const canEditParsers = hasPermission('parsers:edit');
  const { data: logSources, loading, error: logSourcesError, refetch } = useLogSources({
    skip: !canViewLogSources,
  });
  const { mutate: deleteLogSource } = useDeleteLogSource();
  const { mutate: toggleLogSource } = useToggleLogSource();
  const { mutate: deployLogSource } = useDeployLogSource();
  const { mutate: undeployLogSource } = useUndeployLogSource();

  // NAN-6185 / Fable P2-6: Etch telemetry, persisted auto-forged parsers, and quarantined shapes
  // are consolidated right onto Log Sources using lightweight `includeSamples: false` so the
  // list page never transfers megabytes of 64 KiB raw sample bodies on every visit.
  const { data: forgeStatus, refetch: refetchForgeStatus } = useQuery({
    queryKey: ['parsers-forge-status', 'lite'],
    queryFn: () => api.parsersForge.status({ includeSamples: false }),
    enabled: canViewParsers,
    staleTime: 15_000,
    retry: 0,
  });
  const forgeProviderSummary = useMemo(
    () => (forgeStatus ? formatForgeProviderSummary(forgeStatus) : null),
    [forgeStatus],
  );

  const canCreate = hasPermission('log_sources:create');
  const canEdit = hasPermission('log_sources:edit');
  const canDelete = hasPermission('log_sources:delete');
  const canDeploy = hasPermission('log_sources:deploy');
  const canViewSourceConfigs = hasPermission('source_configs:view');

  // Per-source RBAC scoping (NAN-1802): mark feeds whose `source_type` is in the
  // restricted registry. Only fetched for admins who can view scopes — others
  // never see the badge (and don't fire a 403). An empty registry = allow-all.
  const canViewScopes = hasPermission('source_scopes:view');
  const { data: restrictedResp } = useQuery({
    queryKey: ['source-scopes-restricted'],
    queryFn: () => api.sourceScopes.listRestricted(),
    enabled: canViewScopes,
    staleTime: 5 * 60 * 1000,
  });
  // Deny sets are keyed lowercase; a source is restricted when its
  // source_type OR any route key it claims (match_values) is in the registry.
  const restrictedSet = useMemo(
    () => new Set((restrictedResp?.restricted ?? []).map((r) => r.source_type.trim().toLowerCase())),
    [restrictedResp],
  );

  // NAN-4912: per-source connect state ("receiving · not parsed", ...). A read
  // failure only hides the column's extra line; the list still renders.
  const {
    data: connectStatuses,
    isLoading: connectStatusLoading,
    isError: connectStatusError,
  } = useQuery({
    queryKey: CONNECT_STATUS_QUERY_KEY,
    queryFn: () => api.logSourceConnect.listStatus(),
    enabled: canViewLogSources,
    refetchInterval: 30_000,
    retry: 1,
  });
  const connectStatusReady =
    !connectStatusLoading && !connectStatusError && connectStatuses !== undefined;
  const connectById = useMemo(
    () => new Map((connectStatuses ?? []).map((c) => [c.source_id, c])),
    [connectStatuses],
  );

  const canViewUnassigned =
    canViewLogSources && sourceInventoryAccess(hasPermission).allowed;
  const { data: unassignedData } = useQuery<UnassignedSourcesResponse | null>({
    queryKey: UNASSIGNED_SOURCES_QUERY_KEY,
    queryFn: () =>
      api.logSourceConnect?.listUnassigned
        ? api.logSourceConnect.listUnassigned()
        : Promise.resolve(null),
    enabled: canViewUnassigned,
    refetchInterval: 30_000,
    staleTime: 30_000,
    retry: 0,
  });

  // NAN-4941 (main's NAN-3661): flag rows whose pull config or connector feed
  // needs attention. Each list is read only with its own permission; a missing
  // list just means no flag of that kind.
  const { data: sourceConfigs } = useQuery({
    queryKey: ['sourceConfigs'],
    queryFn: () => api.listSourceConfigs(),
    enabled: canViewSourceConfigs,
    staleTime: 30_000,
  });
  const { data: connectorFeeds } = useQuery({
    queryKey: ['connectorFeeds'],
    queryFn: () => api.connectorFeeds.list(),
    enabled: hasPermission('log_sources:view'),
    staleTime: 30_000,
    retry: 1,
  });
  const attentionBySource = useMemo(
    () => deliveryAttentionBySource(logSources ?? [], sourceConfigs, connectorFeeds),
    [logSources, sourceConfigs, connectorFeeds],
  );

  // NAN-6112: the user's saved Add Feed progress, so a draft's "Finish setup"
  // returns to the exact step and early sessions fold directly into Needs you.
  const sessionsApi = addFeedSessionsApi();
  const { data: savedSessions } = useMyAddFeedSessions();
  const canManageAllSessions = !!savedSessions?.can_manage_all && hasPermission('log_sources:delete');
  const { data: allSavedSessions } = useQuery({
    queryKey: [...ADD_FEED_SESSIONS_QUERY_KEY, 'all'],
    queryFn: () => sessionsApi!.list({ scope: 'all' }),
    enabled: !!sessionsApi && canManageAllSessions,
    staleTime: 30_000,
    retry: 1,
  });
  const { canFinishEarly, canDiscardOwn } = addFeedSessionAbilities(hasPermission);
  const savedSessionBySource = useMemo(() => {
    const bySource = new Map<string, AddFeedSessionSummary>();
    for (const s of savedSessions?.sessions ?? []) if (s.log_source_id && !bySource.has(s.log_source_id)) bySource.set(s.log_source_id, s);
    return bySource;
  }, [savedSessions]);
  const [sessionToDiscard, setSessionToDiscard] = useState<AddFeedSessionSummary | null>(null);
  const [discardingSession, setDiscardingSession] = useState(false);

  // Unassigned key/token conversion & quarantined shape forging folded into Needs you
  const canBindToken = canCreate && hasPermission('settings:system');
  const [convertTarget, setConvertTarget] = useState<ConvertUnassignedTarget | null>(null);
  const [showQuietUnboundTokens, setShowQuietUnboundTokens] = useState(false);
  const [confirmForgeEntry, setConfirmForgeEntry] = useState<QuarantinedFingerprintEntry | null>(null);
  const [forgingFingerprint, setForgingFingerprint] = useState<string | null>(null);
  const [openingAddSourceFp, setOpeningAddSourceFp] = useState<string | null>(null);
  const [forgeProgress, setForgeProgress] = useState<string | null>(null);
  const forgeAbortRef = useRef<AbortController | null>(null);

  const [searchParams, setSearchParams] = useSearchParams();
  const searchQuery = searchParams.get('q') ?? '';
  const filter = parseFilterParam(searchParams.get('status'));
  const urlEtchParser = searchParams.get('etch_parser')?.trim() || null;
  const workbenchOpen = canViewParsers && searchParams.get('workbench') === '1';
  const urlEtchRevision = useMemo(() => {
    const raw = searchParams.get('revision');
    if (!raw) return null;
    const parsed = Number.parseInt(raw, 10);
    return Number.isInteger(parsed) && parsed > 0 ? parsed : null;
  }, [searchParams]);
  const [revisionsParser, setRevisionsParser] = useState<string | null>(() => urlEtchParser);
  const [revisionsAutoExpand, setRevisionsAutoExpand] = useState<boolean>(() => Boolean(urlEtchParser));
  const [standaloneDeleteTarget, setStandaloneDeleteTarget] = useState<string | null>(null);
  const [standaloneRepairTarget, setStandaloneRepairTarget] = useState<ParserDriftSnapshot | null>(null);
  const [standaloneRepairingParser, setStandaloneRepairingParser] = useState<string | null>(null);
  const [standaloneTogglingParser, setStandaloneTogglingParser] = useState<string | null>(null);
  const standaloneRepairAbortRef = useRef<AbortController | null>(null);

  const setWorkbenchOpen = useCallback(
    (open: boolean) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (open) next.set('workbench', '1');
          else next.delete('workbench');
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  useEffect(() => {
    return () => {
      standaloneRepairAbortRef.current?.abort();
      forgeAbortRef.current?.abort();
    };
  }, []);

  const handleDiscardSession = useCallback(async () => {
    if (!sessionToDiscard || !sessionsApi) return;
    setDiscardingSession(true);
    try {
      await sessionsApi.discard(sessionToDiscard.id);
      toast({ title: 'Setup discarded' });
    } catch (err) {
      toast({
        title: 'Could not discard the setup',
        description: err instanceof Error ? err.message : 'Try again.',
        variant: 'destructive',
      });
    } finally {
      setDiscardingSession(false);
      setSessionToDiscard(null);
      void queryClient.invalidateQueries({ queryKey: ADD_FEED_SESSIONS_QUERY_KEY });
    }
  }, [sessionToDiscard, sessionsApi, toast, queryClient]);

  // Lazily resolve full sample_lines on demand (Fable P2-6 / R2 P2-3: never fall back to truncated sample_preview).
  const resolveQuarantineSamples = useCallback(
    async (
      entry: QuarantinedFingerprintEntry,
    ): Promise<
      | { ok: true; samples: string[] }
      | { ok: false; reason: 'empty' | 'error'; message?: string }
    > => {
      const inline = (entry.sample_lines ?? []).filter((s) => s.trim().length > 0);
      if (inline.length > 0) return { ok: true, samples: inline };
      try {
        const fullStatus = await api.parsersForge.status({ includeSamples: true });
        const matched = (fullStatus.quarantined_entries ?? []).find(
          (e) =>
            e.fingerprint === entry.fingerprint &&
            (e.source_hint ?? '') === (entry.source_hint ?? ''),
        );
        const fetched = (matched?.sample_lines ?? []).filter((s) => s.trim().length > 0);
        if (fetched.length > 0) return { ok: true, samples: fetched };
        return { ok: false, reason: 'empty' };
      } catch (err) {
        return {
          ok: false,
          reason: 'error',
          message: err instanceof Error ? err.message : undefined,
        };
      }
    },
    [],
  );

  const handleOpenQuarantineInAddSource = useCallback(
    async (entry: QuarantinedFingerprintEntry) => {
      setOpeningAddSourceFp(entry.fingerprint);
      try {
        const resolved = await resolveQuarantineSamples(entry);
        if (!resolved.ok) {
          toast({
            title:
              resolved.reason === 'error'
                ? 'Failed to load quarantined samples'
                : 'No sample payloads available',
            description:
              resolved.reason === 'error'
                ? resolved.message ||
                  'Could not fetch full sample payloads for this fingerprint. Please try again.'
                : `Fingerprint ${entry.fingerprint} has no buffered full sample payloads available.`,
            variant: 'destructive',
          });
          return;
        }
        navigate('/ingestion/log-sources/new', {
          state: {
            quarantineSamples: resolved.samples,
            quarantineFingerprint: entry.fingerprint,
            sourceHint: entry.source_hint ?? '',
          },
        });
      } finally {
        setOpeningAddSourceFp(null);
      }
    },
    [resolveQuarantineSamples, toast, navigate],
  );

  const handleForgeQuarantined = useCallback(
    async (entry: QuarantinedFingerprintEntry) => {
      forgeAbortRef.current?.abort();
      const ctrl = new AbortController();
      forgeAbortRef.current = ctrl;
      setForgingFingerprint(entry.fingerprint);
      setForgeProgress('Loading quarantined samples…');
      try {
        const resolved = await resolveQuarantineSamples(entry);
        if (!resolved.ok) {
          toast({
            title:
              resolved.reason === 'error'
                ? 'Failed to load quarantined samples'
                : 'No sample payloads available',
            description:
              resolved.reason === 'error'
                ? resolved.message ||
                  'Could not fetch full sample payloads before forging. Please try again.'
                : `Fingerprint ${entry.fingerprint} has no buffered sample lines to forge.`,
            variant: 'destructive',
          });
          return;
        }
        setForgeProgress('Synthesizing OCSF parser…');
        const promote = canEditParsers;
        const res = await api.parsersForge.synth(
          {
            samples: resolved.samples,
            source_hint: entry.source_hint ?? null,
            fingerprint: entry.fingerprint,
            promote,
          },
          {
            signal: ctrl.signal,
            onProgress: (p) => {
              if (p.message) setForgeProgress(p.message);
            },
          },
        );
        void queryClient.invalidateQueries({ queryKey: ['parsers-forge-status'] });
        void queryClient.invalidateQueries({ queryKey: ['log-sources'] });
        void refetchForgeStatus();
        if (canViewLogSources) void refetch();
        if (promote && res.promoted) {
          toast({
            title: `Forged & published ${res.parser_name}${res.revision ? ` (v${res.revision})` : ''}`,
            description: `OCSF ${res.ocsf_version} verification passed and parser is live.`,
          });
        } else if (promote && !res.promoted) {
          toast({
            title: 'Publish blocked by checks',
            description: res.rejection_reason || 'Open in Add source to refine the draft.',
            variant: 'destructive',
          });
        } else {
          toast({
            title: `Built draft ${res.parser_name}`,
            description: res.verification.passed
              ? 'Passed all checks. Open in Add source to publish.'
              : res.rejection_reason || 'Review diagnostics in Add source.',
            variant: res.verification.passed ? 'default' : 'destructive',
          });
        }
      } catch (err) {
        if ((err as { code?: string }).code === 'ABORTED') return;
        toast({
          title: 'Forge failed',
          description: err instanceof Error ? err.message : 'Unable to forge quarantined source.',
          variant: 'destructive',
        });
      } finally {
        setForgingFingerprint(null);
        setForgeProgress(null);
      }
    },
    [resolveQuarantineSamples, canEditParsers, queryClient, refetchForgeStatus, canViewLogSources, refetch, toast],
  );

  useEffect(() => {
    if (urlEtchParser) {
      setRevisionsParser(urlEtchParser);
      setRevisionsAutoExpand(true);
    }
  }, [urlEtchParser]);

  const closeRevisionsSheet = useCallback(() => {
    setRevisionsParser(null);
    setRevisionsAutoExpand(false);
    if (searchParams.has('etch_parser') || searchParams.has('revision')) {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.delete('etch_parser');
          next.delete('revision');
          return next;
        },
        { replace: true },
      );
    }
  }, [searchParams, setSearchParams]);

  const standaloneRepairMutation = useMutation({
    mutationFn: (snap: ParserDriftSnapshot) => {
      standaloneRepairAbortRef.current?.abort();
      const ctrl = new AbortController();
      standaloneRepairAbortRef.current = ctrl;
      setStandaloneRepairingParser(snap.parser_name);
      return api.parsersForge.repair(
        {
          parser_name: snap.parser_name,
          drifted_samples: snap.unmapped_key_spike_samples,
          promote: true,
        },
        { signal: ctrl.signal },
      );
    },
    onSuccess: (res) => {
      void refetchForgeStatus();
      toast({
        title: res.promoted_v2
          ? `Repaired & published ${res.parser_name}${res.revision ? ` (v${res.revision})` : ''}`
          : res.promotion_allowed
            ? `Drift repair ready (${res.parser_name})`
            : 'Repair blocked, v1 kept live',
        description: res.blocked_reason || `Goldens ${res.golden_passed}/${res.golden_total}`,
        variant: res.promotion_allowed ? 'default' : 'destructive',
      });
    },
    onError: (err: Error) => {
      if ((err as { code?: string }).code === 'ABORTED') return;
      toast({ title: 'Drift repair failed', description: err.message, variant: 'destructive' });
    },
    onSettled: () => setStandaloneRepairingParser(null),
  });

  const standaloneToggleMutation = useMutation({
    mutationFn: ({ parserName, nextStatus }: { parserName: string; nextStatus: 'active' | 'disabled' }) => {
      setStandaloneTogglingParser(parserName);
      return api.parsersForge.updateStatus(parserName, { status: nextStatus });
    },
    onSuccess: (res) => {
      void refetchForgeStatus();
      toast({
        title: `${res.parser_name} ${res.status === 'disabled' ? 'disabled' : 'enabled'}`,
        description: `Updated in Postgres and synced to ${res.synced_nodes?.length ?? 0} ingest node(s).`,
      });
    },
    onError: (err: Error) => {
      toast({ title: 'Status update failed', description: err.message, variant: 'destructive' });
    },
    onSettled: () => setStandaloneTogglingParser(null),
  });

  const standaloneDeleteMutation = useMutation({
    mutationFn: (parserName: string) => api.parsersForge.deleteParser(parserName),
    onSuccess: (res) => {
      setStandaloneDeleteTarget(null);
      void refetchForgeStatus();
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

  const setSearchQuery = useCallback(
    (value: string) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (value) next.set('q', value);
          else next.delete('q');
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  const setFilter = useCallback(
    (nextFilter: FilterId) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (nextFilter === 'all') next.delete('status');
          else next.set('status', nextFilter);
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  // Confirmation dialog state — preserved from prior implementation. Toggling a feed
  // is treated as a meaningful operational change (a disabled feed is a real outage
  // signal); deploy / undeploy / delete carry obvious destructive risk.
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
  const [deployDialogOpen, setDeployDialogOpen] = useState(false);
  const [undeployDialogOpen, setUndeployDialogOpen] = useState(false);
  const [toggleDialogOpen, setToggleDialogOpen] = useState(false);
  const [logSourceToDelete, setLogSourceToDelete] = useState<LogSource | null>(null);
  const [logSourceToAction, setLogSourceToAction] = useState<LogSource | null>(null);
  const [selectedSourceId, setSelectedSourceId] = useState<string | null>(null);

  // Routing-rule guard before delete
  const [associatedRoutingRules, setAssociatedRoutingRules] = useState<
    Array<{ configId: string; configName: string; ruleId: string; matchValue: string }>
  >([]);
  const [checkingAssociatedRules, setCheckingAssociatedRules] = useState(false);

  const sources = useMemo(() => logSources ?? [], [logSources]);
  const driftPolicy = forgeStatus?.drift_policy ?? DEFAULT_DRIFT_POLICY;

  // Merge live & Postgres Etch parsers and match them + drift telemetry to LogSource rows.
  const { driftBySourceId, etchParserBySourceId, standaloneParsers, matchingSourceForRevisions } = useMemo(() => {
    const driftSnaps = forgeStatus?.drift_telemetry ?? [];
    const driftByName = new Map<string, MatchedDriftInfo>();
    for (const snap of driftSnaps) {
      driftByName.set(snap.parser_name.toLowerCase(), {
        snapshot: snap,
        drifted: isDrifted(snap, driftPolicy),
      });
    }

    const byName = new Map<string, MergedEtchParser>();
    for (const live of forgeStatus?.auto_forged_parsers ?? []) {
      const updatedTitle = live.updated_at_ms > 0 ? new Date(live.updated_at_ms).toISOString() : '';
      byName.set(live.parser_name, {
        parserName: live.parser_name,
        sourceType: live.source_type,
        revision: live.revision,
        status: live.status ?? 'active',
        fingerprints: live.fingerprints,
        updatedLabel: updatedTitle ? formatUTCCompact(updatedTitle) : '-',
        updatedTitle,
        drift: driftByName.get(live.parser_name.toLowerCase()) ?? null,
      });
    }
    for (const pg of forgeStatus?.persisted_parsers ?? []) {
      const name = pg.name || pg.parser_name || '';
      if (!name) continue;
      const existing = byName.get(name);
      const updatedTitle = pg.updated_at || '';
      if (existing) {
        existing.revision = pg.current_revision;
        existing.status = pg.status;
        if (pg.fingerprint && !existing.fingerprints.includes(pg.fingerprint)) {
          existing.fingerprints = [...existing.fingerprints, pg.fingerprint];
        }
        if (updatedTitle) {
          existing.updatedLabel = formatUTCCompact(updatedTitle);
          existing.updatedTitle = updatedTitle;
        }
      } else {
        byName.set(name, {
          parserName: name,
          sourceType: pg.source_hint || name.replace(/_ocsf(?:auto)?$/, ''),
          revision: pg.current_revision,
          status: pg.status,
          fingerprints: pg.fingerprint ? [pg.fingerprint] : [],
          updatedLabel: updatedTitle ? formatUTCCompact(updatedTitle) : '-',
          updatedTitle,
          drift: driftByName.get(name.toLowerCase()) ?? null,
        });
      }
    }

    const allParsers = Array.from(byName.values());
    const dMap = new Map<string, MatchedDriftInfo>();
    const pMap = new Map<string, MergedEtchParser>();
    const matchedParserNames = new Set<string>();

    for (const ls of sources) {
      const slugs = logSourceEtchSlugs(ls);
      const matchedSnap = driftSnaps.find((snap) => matchesEtchSource([snap.parser_name], slugs));
      if (matchedSnap) {
        dMap.set(ls.id, { snapshot: matchedSnap, drifted: isDrifted(matchedSnap, driftPolicy) });
      }
      const matchedP = allParsers.find((p) => matchesEtchSource([p.parserName, p.sourceType], slugs));
      if (matchedP) {
        pMap.set(ls.id, matchedP);
        matchedParserNames.add(matchedP.parserName);
      }
    }

    const standalone = allParsers.filter((p) => !matchedParserNames.has(p.parserName));
    const matchForRev = revisionsParser
      ? (sources.find((ls) => matchesEtchSource([revisionsParser], logSourceEtchSlugs(ls))) ?? null)
      : null;

    return {
      driftBySourceId: dMap,
      etchParserBySourceId: pMap,
      standaloneParsers: standalone,
      matchingSourceForRevisions: matchForRev ? { id: matchForRev.id, name: matchForRev.name } : null,
    };
  }, [forgeStatus, driftPolicy, sources, revisionsParser]);

  const pendingReviewCount = forgeStatus?.auto_heal?.pending_review_count ?? 0;

  const stats = useMemo(() => {
    let receiving = 0;
    let quiet = 0;
    let neverSent = 0;
    let paused = 0;
    let deployed = 0;
    let ready = 0;
    let warn = 0;
    let drifted = 0;
    let draft = 0;
    for (const ls of sources) {
      if (connectStatusReady || !ls.enabled) {
        const bucket = derivePartitionBucket(ls, connectById.get(ls.id));
        if (bucket === 'receiving') receiving += 1;
        else if (bucket === 'quiet') quiet += 1;
        else if (bucket === 'never_sent') neverSent += 1;
        else paused += 1;
      }

      const status = deriveStatus(ls);
      if (status === 'deployed') deployed += 1;
      else if (status === 'ready') ready += 1;
      else if (status === 'draft') draft += 1;
      if (derivePendingDeploy(ls)) warn += 1;
      if (driftBySourceId.get(ls.id)?.drifted) drifted += 1;
    }
    return {
      total: sources.length,
      receiving,
      quiet,
      neverSent,
      paused,
      deployed,
      ready,
      warn,
      drifted,
      draft,
    };
  }, [sources, connectById, connectStatusReady, driftBySourceId]);

  const needsYouItems = useMemo<NeedsYouItem[]>(() => {
    const items: NeedsYouItem[] = [];
    const seenSources = new Set<string>();

    // Priority 1: Unexpected silence or volume drop (only when connect-status loaded cleanly)
    if (connectStatusReady) {
      for (const ls of sources) {
        if (!ls.enabled) continue;
        const connect = connectById.get(ls.id);
        if (connect?.health_state === 'silent_unexpected') {
          seenSources.add(ls.id);
          items.push({
            id: `silent-${ls.id}`,
            group: 'default',
            title: ls.name,
            reason: connect.health_reason || 'Stopped sending events unexpectedly',
            detail: connect.last_seen
              ? `Last event ${formatLastEvent(connect.last_seen)}. Check sender delivery or credentials.`
              : undefined,
            actions: [
              {
                label: 'Trace delivery',
                href: `/ingestion/log-sources/${encodeURIComponent(ls.id)}`,
              },
            ],
          });
        } else if (connect?.health_state === 'volume_dropped') {
          seenSources.add(ls.id);
          items.push({
            id: `drop-${ls.id}`,
            group: 'default',
            title: ls.name,
            reason: connect.health_reason || 'Volume dropped below normal range',
            detail: 'A few events may still get through, so a 24-hour check alone would look healthy.',
            actions: [
              {
                label: 'Trace delivery',
                href: `/ingestion/log-sources/${encodeURIComponent(ls.id)}`,
              },
            ],
          });
        }
      }
    }

    // Priority 2: Collector / pull delivery attention
    for (const ls of sources) {
      if (seenSources.has(ls.id)) continue;
      const attn = attentionBySource.get(ls.id);
      if (attn && attn.length > 0) {
        seenSources.add(ls.id);
        items.push({
          id: `delivery-${ls.id}`,
          group: 'default',
          title: ls.name,
          reason: attn[0].reason || 'Delivery issue detected',
          actions: [
            {
              label: 'Trace delivery',
              href: `/ingestion/log-sources/${encodeURIComponent(ls.id)}`,
            },
          ],
        });
      }
    }

    // Priority 3: Receiving unparsed or low parse success rate (<95%)
    if (connectStatusReady) {
      for (const ls of sources) {
        if (seenSources.has(ls.id) || !ls.enabled) continue;
        const connect = connectById.get(ls.id);
        const hasLiveParser = hasLiveNonPassthroughParser(ls);
        // NAN-6222: ONLY claim "no parser is live" when there genuinely IS no live non-passthrough
        // parser (`!ls.deployed || ls.lifecycle_status === 'draft' || isPassthroughVrl(ls.parser_vrl)`).
        const notParsed =
          !hasLiveParser && (receivingWithoutParser(ls, connect) || connect?.health_state === 'not_parsed');
        const effectiveParsedPct = connect?.recent_parsed_pct ?? connect?.parsed_pct;
        const lowParse =
          connect != null &&
          connect.events_24h > 0 &&
          ((effectiveParsedPct != null &&
            Number.isFinite(effectiveParsedPct) &&
            effectiveParsedPct < 95) ||
            (hasLiveParser && connect.health_state === 'not_parsed'));
        if (notParsed) {
          seenSources.add(ls.id);
          const sess = savedSessionBySource.get(ls.id);
          const noParserReason = 'Events are arriving, but no parser is live';
          items.push({
            id: `unparsed-${ls.id}`,
            group: 'default',
            title: ls.name,
            reason: noParserReason,
            detail: sess
              ? `Setup stopped on ${STAGE_LABEL[sess.step] ?? sess.step}.`
              : (connect?.health_reason && connect.health_reason !== noParserReason
                  ? connect.health_reason
                  : 'Finish the parser so events map into OCSF fields.'),
            actions: [
              {
                label: 'Finish the parser',
                href: sess ? resumeHref(sess) : `${ADD_DATA_PATH}?source_id=${encodeURIComponent(ls.id)}&stage=parse`,
              },
            ],
          });
        } else if (lowParse && connect) {
          seenSources.add(ls.id);
          const pctValue =
            effectiveParsedPct != null && Number.isFinite(effectiveParsedPct) ? effectiveParsedPct : 0;
          items.push({
            id: `lowparse-${ls.id}`,
            group: 'default',
            title: ls.name,
            reason: `Only ${pctValue.toFixed(1)}% of events parsed cleanly`,
            detail: 'Review unmapped or failing sample events in the parser.',
            actions: [
              {
                label: 'Review parser',
                href: `/ingestion/log-sources/${encodeURIComponent(ls.id)}?tab=forge`,
              },
            ],
          });
        }
      }
    }

    // Priority 4: Etch schema drift
    for (const ls of sources) {
      if (seenSources.has(ls.id)) continue;
      const drift = driftBySourceId.get(ls.id);
      if (drift?.drifted) {
        seenSources.add(ls.id);
        items.push({
          id: `drift-${ls.id}`,
          group: 'default',
          title: ls.name,
          reason: driftReasonText(drift.snapshot, driftPolicy),
          detail: 'Incoming log schema drifted from the active OCSF parser.',
          actions: [
            {
              label: 'Repair drift',
              href: `/ingestion/log-sources/${encodeURIComponent(ls.id)}?tab=forge`,
            },
          ],
        });
      }
    }

    // Priority 5: In-progress Add Feed setups left before a draft existed (NAN-6112)
    if (sessionsApi) {
      const ownEarly = (savedSessions?.sessions ?? []).filter((s) => !s.log_source_id);
      for (const s of ownEarly) {
        const actions: NeedsYouAction[] = [];
        if (canFinishEarly) {
          actions.push({ label: 'Finish setup', href: resumeHref(s) });
        }
        if (canDiscardOwn) {
          actions.push({
            label: 'Discard',
            tone: 'muted',
            onClick: () => setSessionToDiscard(s),
          });
        }
        items.push({
          id: `session-own-${s.id}`,
          group: 'in_progress',
          rowTestId: 'in-progress-own',
          title: s.title || 'Untitled source',
          reason: `Setup stopped on ${STAGE_LABEL[s.step] ?? s.step}`,
          detail: `Saved ${formatRelativeCompact(s.updated_at)}.`,
          actions,
        });
      }
      if (canManageAllSessions) {
        const others = (allSavedSessions?.sessions ?? []).filter(
          (s) => s.user_id !== user?.id && isResumable(s),
        );
        for (const s of others) {
          items.push({
            id: `session-other-${s.id}`,
            group: 'in_progress',
            rowTestId: 'in-progress-other',
            title: s.log_source_name || s.title || 'Untitled source',
            reason: `Setup stopped on ${STAGE_LABEL[s.step] ?? s.step}`,
            detail: `${s.user_name ?? 'Another user'}, ${formatRelativeCompact(s.updated_at)}.`,
            actions: [
              {
                label: 'Discard',
                tone: 'muted',
                onClick: () => setSessionToDiscard(s),
              },
            ],
          });
        }
      }
    }

    // Priority 6: Unassigned incoming route keys, quarantined Etch shapes & unbound tokens
    for (const s of unassignedData?.sources ?? []) {
      items.push({
        id: `unassigned-key-${s.route_key}`,
        group: 'unassigned',
        rowTestId: 'unassigned-key',
        title: s.route_key,
        reason: `${formatCompactNumber(s.events_24h)} events today with no source to land in`,
        detail: s.last_seen
          ? `The last one arrived ${formatRelativeCompact(s.last_seen)}.`
          : 'Arriving without a matching log source.',
        statusNote: !s.convertible
          ? {
              label: 'Fix at sender',
              tone: 'warning',
              title: "This name has characters a source key can't use. Fix the source type on the sender.",
            }
          : undefined,
        actions:
          s.convertible && canCreate
            ? [
                {
                  label: 'Create its source',
                  onClick: () => setConvertTarget({ kind: 'key', source: s }),
                },
              ]
            : [],
      });
    }

    for (const entry of forgeStatus?.quarantined_entries ?? []) {
      const sample = entry.sample_preview ?? entry.sample_lines?.[0] ?? '';
      const entryKey = `${entry.fingerprint}::${entry.source_hint ?? ''}`;
      const busy = forgingFingerprint === entry.fingerprint;
      const openingAdd = openingAddSourceFp === entry.fingerprint;
      const hasSamples =
        (entry.sample_lines?.length ?? 0) > 0 ||
        (entry.sample_count ?? 0) > 0 ||
        Boolean(entry.sample_preview?.trim());
      const actions: NeedsYouAction[] = [];
      if (canCreateParsers) {
        actions.push({
          label: 'Forge',
          disabled: !hasSamples || forgingFingerprint !== null,
          loading: busy,
          title: !hasSamples
            ? 'No buffered sample lines available'
            : canEditParsers
              ? 'Synthesize and publish an OCSF parser with etch'
              : 'Synthesize a draft OCSF parser with etch',
          onClick: () => setConfirmForgeEntry(entry),
          testId: `quarantine-forge-${entry.fingerprint}`,
        });
      }
      if (canCreate) {
        actions.push({
          label: 'Add source',
          disabled: !hasSamples || openingAdd,
          onClick: () => void handleOpenQuarantineInAddSource(entry),
          testId: `quarantine-add-source-${entry.fingerprint}`,
        });
      }
      items.push({
        id: `quarantine-${entryKey}`,
        group: 'unassigned',
        title: entry.source_hint || entry.fingerprint,
        reason: `${formatCompactNumber(entry.event_count)} quarantined events with no parser`,
        detail:
          busy && forgeProgress
            ? forgeProgress
            : sample
              ? truncateSamplePreview(sample)
              : entry.fingerprint,
        actions,
      });
    }

    // NAN-5770: split unbound tokens into sampled-traffic tokens (actively refused / HTTP 401)
    // vs. quiet tokens with no sampled traffic (collapsed behind an explicit toggle so none are hidden
    // and every token can still be bound individually).
    const unboundTokens = unassignedData?.unbound_tokens ?? [];
    const usedUnboundTokens = unboundTokens.filter(
      (t) => (t.request_count ?? 0) > 0 || Boolean(t.last_used_at),
    );
    const quietUnboundTokens = unboundTokens.filter(
      (t) => !((t.request_count ?? 0) > 0 || Boolean(t.last_used_at)),
    );
    const visibleUnboundTokens = showQuietUnboundTokens
      ? [...usedUnboundTokens, ...quietUnboundTokens]
      : usedUnboundTokens;

    for (const tok of visibleUnboundTokens) {
      const hasTraffic = (tok.request_count ?? 0) > 0 || Boolean(tok.last_used_at);
      const actions: NeedsYouAction[] = [];
      if (canBindToken) {
        actions.push({
          label: 'Bind',
          onClick: () => setConvertTarget({ kind: 'token', token: tok }),
        });
      }
      actions.push({ label: 'Credentials', href: INGEST_CREDENTIALS_PATH, tone: 'muted' });
      items.push({
        id: `unbound-token-${tok.credential_id}`,
        group: 'unassigned',
        rowTestId: 'unassigned-token',
        title: tok.name || 'Install token',
        reason: hasTraffic
          ? 'Unbound ingest token with recent traffic — senders get HTTP 401'
          : 'Unbound ingest token with no sampled traffic',
        detail: hasTraffic
          ? `${tok.token_prefix}… · ${formatCompactNumber(tok.request_count ?? 0)} req${tok.last_used_at ? ` · last used ${formatRelativeCompact(tok.last_used_at)}` : ''}. Bind to a new source or revoke in Credentials.`
          : `${tok.token_prefix}… · Sample can miss refused requests. Bind if still used, or revoke in Credentials.`,
        actions,
      });
    }

    if (quietUnboundTokens.length > 0) {
      items.push({
        id: 'unbound-quiet-tokens',
        group: 'unassigned',
        rowTestId: 'unassigned-quiet-tokens',
        title: 'Unbound tokens',
        reason: `${quietUnboundTokens.length} unbound ingest ${quietUnboundTokens.length === 1 ? 'token has' : 'tokens have'} no sampled traffic`,
        detail: 'The usage sample can miss refused requests. Expand to bind individual tokens or manage them in Credentials.',
        actions: [
          {
            label: showQuietUnboundTokens ? 'Hide' : 'Show',
            onClick: () => setShowQuietUnboundTokens((v) => !v),
            testId: 'unassigned-quiet-toggle',
          },
          { label: 'Credentials', href: INGEST_CREDENTIALS_PATH, tone: 'muted' },
        ],
      });
    }

    return items;
  }, [
    sources,
    connectById,
    connectStatusReady,
    attentionBySource,
    savedSessionBySource,
    driftBySourceId,
    driftPolicy,
    sessionsApi,
    savedSessions?.sessions,
    canFinishEarly,
    canDiscardOwn,
    canManageAllSessions,
    allSavedSessions?.sessions,
    user?.id,
    unassignedData,
    canCreate,
    forgeStatus?.quarantined_entries,
    forgingFingerprint,
    openingAddSourceFp,
    canCreateParsers,
    canEditParsers,
    forgeProgress,
    handleOpenQuarantineInAddSource,
    canBindToken,
    showQuietUnboundTokens,
  ]);

  const visibleNeedsYouItems = useMemo(() => {
    if (filter === 'all' && !searchQuery.trim()) return needsYouItems;
    return needsYouItems.filter(
      (item) => item.group === 'in_progress' || item.group === 'unassigned',
    );
  }, [needsYouItems, filter, searchQuery]);

  const headerSummary = useMemo(() => {
    if (logSourcesError) return 'Could not load log sources.';
    if (stats.total === 0) {
      return needsYouItems.length > 0
        ? `No sources connected yet. ${needsYouItems.length} ${needsYouItems.length === 1 ? 'thing needs' : 'things need'} you.`
        : 'Connect a cloud queue, SaaS API, or push endpoint to start collecting events.';
    }
    const base = connectStatusReady
      ? `${stats.receiving} of ${stats.total} ${stats.total === 1 ? 'source' : 'sources'} sent events in the last 24 hours.`
      : `${stats.total} ${stats.total === 1 ? 'source' : 'sources'} configured.`;
    if (needsYouItems.length === 0) return base;
    return `${base} ${needsYouItems.length} ${needsYouItems.length === 1 ? 'thing needs' : 'things need'} you.`;
  }, [logSourcesError, stats.total, stats.receiving, connectStatusReady, needsYouItems.length]);

  const rollingRatePerMin = useMemo(() => {
    let sum = 0;
    let hasRolling = false;
    for (const ls of sources) {
      const c = connectById.get(ls.id);
      if (c?.current_rate_per_min != null && Number.isFinite(c.current_rate_per_min)) {
        sum += c.current_rate_per_min;
        hasRolling = true;
      }
    }
    return hasRolling ? sum : null;
  }, [sources, connectById]);

  const totalEvents24h = useMemo(() => {
    let sum = 0;
    for (const ls of sources) {
      sum += connectById.get(ls.id)?.events_24h ?? 0;
    }
    return sum;
  }, [sources, connectById]);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return sources.filter((ls) => {
      const connect = connectById.get(ls.id);
      const bucket = connectStatusReady || !ls.enabled ? derivePartitionBucket(ls, connect) : null;
      const status = deriveStatus(ls);
      if (filter === 'receiving' && bucket !== 'receiving') return false;
      if (filter === 'quiet' && bucket !== 'quiet') return false;
      if (filter === 'never_sent' && bucket !== 'never_sent') return false;
      if (filter === 'paused' && bucket !== 'paused') return false;
      if (filter === 'deployed' && status !== 'deployed') return false;
      if (filter === 'ready' && status !== 'ready') return false;
      if (filter === 'draft' && status !== 'draft') return false;
      if (filter === 'warn' && !derivePendingDeploy(ls)) return false;
      if (filter === 'drifted' && !driftBySourceId.get(ls.id)?.drifted) return false;
      if (!q) return true;
      const hay = [ls.name, ls.description, ls.vendor, ls.product, ls.source_type, ls.namespace]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [sources, connectById, connectStatusReady, searchQuery, filter, driftBySourceId]);

  const visibleRows = filtered;
  const visibleIds = useMemo(() => visibleRows.map((ls) => ls.id), [visibleRows]);
  const selectedSource = useMemo(
    () => (selectedSourceId ? visibleRows.find((ls) => ls.id === selectedSourceId) ?? null : null),
    [visibleRows, selectedSourceId],
  );

  const pivtActions = useMemo(
    () => [
      definePivtAction<{ filter?: FilterId; search?: string }>({
        name: 'log_sources.filter',
        description:
          'Filter the log sources list by health/status (all, receiving, quiet, never_sent, paused, warn, drifted, deployed, ready, draft) or search query.',
        params: {
          filter: {
            type: 'enum',
            description: 'Status filter',
            values: ['all', 'receiving', 'quiet', 'never_sent', 'paused', 'warn', 'drifted', 'deployed', 'ready', 'draft'],
          },
          search: { type: 'string', description: 'Name/vendor/product/source_type substring (empty clears)', maxLength: 200 },
        },
        permission: 'log_sources:view',
        mutates: false,
        run: async (p) => {
          if (p.filter !== undefined) setFilter(p.filter);
          if (p.search !== undefined) setSearchQuery(p.search);
          return { summary: 'Filtered log sources' };
        },
      }),
    ],
    [setFilter, setSearchQuery],
  );

  usePivtPage({
    icon: 'Package',
    getContext: () => ({
      pageKey: 'log-sources',
      title: 'Log Sources',
      facts: [
        { label: 'showing', value: `${filtered.length} of ${stats.total}` },
        { label: 'status', value: `${stats.deployed} deployed, ${stats.ready} ready, ${stats.draft} draft` },
        ...(stats.warn > 0 ? [{ label: 'pending', value: `${stats.warn} pending deploy` }] : []),
        ...(filter !== 'all' || searchQuery ? [{ label: 'filter', value: `${filter}${searchQuery ? ` (${searchQuery})` : ''}` }] : []),
      ],
      data: {
        counts: stats,
        filters: { status: filter, search: searchQuery || null },
        sources: filtered.slice(0, 15).map((ls) => {
          const connect = connectById.get(ls.id);
          const attn = attentionBySource.get(ls.id);
          return {
            id: ls.id,
            name: ls.name,
            source_type: ls.source_type,
            vendor: ls.vendor ?? null,
            product: ls.product ?? null,
            status: deriveStatus(ls),
            pending_deploy: derivePendingDeploy(ls),
            connect_state: connect?.state ?? null,
            attention: attn?.length ? attn.slice(0, 3).map((a) => `${a.kind}:${a.level} (${a.reason})`) : null,
          };
        }),
      },
    }),
    actions: pivtActions,
    suggestions: [
      'Which log sources have pending deploys or delivery issues?',
      'Which sources are receiving unparsed events?',
    ],
  });

  // ----- mutations -----

  const handleOpenToggle = (ls: LogSource) => {
    setLogSourceToAction(ls);
    setToggleDialogOpen(true);
  };

  const handleToggle = async () => {
    if (!logSourceToAction) return;
    try {
      await toggleLogSource({ id: logSourceToAction.id, enabled: !logSourceToAction.enabled });
      toast({
        title: logSourceToAction.enabled ? 'Log source disabled' : 'Log source enabled',
        description: `"${logSourceToAction.name}" has been ${
          logSourceToAction.enabled ? 'disabled' : 'enabled'
        }.`,
      });
      setToggleDialogOpen(false);
      setLogSourceToAction(null);
      refetch();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to toggle log source',
        variant: 'destructive',
      });
    }
  };

  const handleOpenDeploy = (ls: LogSource) => {
    setLogSourceToAction(ls);
    setDeployDialogOpen(true);
  };

  const handleDeploy = async () => {
    if (!logSourceToAction) return;
    // NAN-5132: the row shows the job's phase; the dialog need not stay open.
    setDeployDialogOpen(false);
    try {
      const result = await deployLogSource({ id: logSourceToAction.id });
      toastDeployResult(toast, (generation) => api.getDeliveryStatus(generation), result, {
        title: 'Deployed',
        description: `"${logSourceToAction.name}" has been deployed to the ingest pipeline.`,
      });
      setDeployDialogOpen(false);
      setLogSourceToAction(null);
      refetch();
    } catch (err) {
      toast({
        title: 'Deployment failed',
        description: err instanceof Error ? err.message : 'Failed to deploy',
        variant: 'destructive',
      });
    }
  };

  const handleOpenUndeploy = (ls: LogSource) => {
    setLogSourceToAction(ls);
    setUndeployDialogOpen(true);
  };

  const handleUndeploy = async () => {
    if (!logSourceToAction) return;
    setUndeployDialogOpen(false);
    try {
      await undeployLogSource(logSourceToAction.id);
      toast({
        title: 'Undeployed',
        description: `"${logSourceToAction.name}" has been removed from the ingest pipeline.`,
      });
      setUndeployDialogOpen(false);
      setLogSourceToAction(null);
      refetch();
    } catch (err) {
      toast({
        title: 'Undeploy failed',
        description: err instanceof Error ? err.message : 'Failed to undeploy',
        variant: 'destructive',
      });
    }
  };

  const handleDelete = async () => {
    if (!logSourceToDelete) return;
    try {
      await deleteLogSource(logSourceToDelete.id);
      toast({
        title: 'Deleted',
        description: `"${logSourceToDelete.name}" has been deleted.`,
      });
      setDeleteDialogOpen(false);
      setLogSourceToDelete(null);
      setAssociatedRoutingRules([]);
      refetch();
      queryClient.invalidateQueries({ queryKey: ['parser-repository-parsers'] });
      // NAN-5760: SIEM Health follows the source registry.
      queryClient.invalidateQueries({ queryKey: ['siem-health'] });
      queryClient.invalidateQueries({ queryKey: ['log-source-health-series'] });
    } catch (err) {
      toast({
        title: 'Delete failed',
        description: err instanceof Error ? err.message : 'Failed to delete',
        variant: 'destructive',
      });
    }
  };

  // Routing-rule guard: a delete must surface any source-config rules that route events
  // to this log source's match_values, so the user can clear them up first. Only for
  // users who can view source configs (NAN-5972).
  const checkAssociatedRoutingRules = async (logSource: LogSource) => {
    if (!logSource.match_values?.length || !canViewSourceConfigs) {
      setAssociatedRoutingRules([]);
      return;
    }
    setCheckingAssociatedRules(true);
    try {
      setAssociatedRoutingRules(
        await findAssociatedRoutingRules(logSource.match_values, canViewSourceConfigs, api),
      );
    } finally {
      setCheckingAssociatedRules(false);
    }
  };

  const handleDeleteClick = async (logSource: LogSource) => {
    setLogSourceToDelete(logSource);
    setDeleteDialogOpen(true);
    await checkAssociatedRoutingRules(logSource);
  };

  return (
    <TooltipProvider delayDuration={200}>
      {/* NAN-6192 Screen 1: clean full-width Sources home matching Dan's handoff (no legacy 4-tab bar or summary chart). */}
      <LogSourcesPageShell active="sources" tabs={false} testId="log-sources-page" className="gap-6 pb-8">
        <header className="flex flex-wrap items-end justify-between gap-4">
          <div className="min-w-0 space-y-1">
            <h1 className="text-[22px] leading-[28px] font-semibold tracking-tight text-foreground">
              Sources
            </h1>
            <p className="text-[13px] text-muted-foreground">{headerSummary}</p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <Button
              asChild
              variant="outline"
              size="sm"
              className="h-9 px-3.5 text-[13px] font-medium"
              data-testid="log-sources-all-credentials"
            >
              <Link to={INGEST_CREDENTIALS_PATH}>All credentials</Link>
            </Button>
            {canViewParsers && (
              <Button
                type="button"
                variant={workbenchOpen ? 'default' : 'outline'}
                size="sm"
                className="h-9 gap-1.5 px-3.5 text-[13px] font-medium"
                onClick={() => setWorkbenchOpen(!workbenchOpen)}
                data-testid="open-etch-workbench-btn"
              >
                {workbenchOpen ? (
                  <>
                    <ArrowLeft className="w-3.5 h-3.5" strokeWidth={1.5} />
                    Back to sources
                  </>
                ) : (
                  'Etch workbench'
                )}
              </Button>
            )}
            {canCreate && (
              <Button
                size="sm"
                className="h-9 px-4 text-[13px] font-medium"
                data-testid="log-sources-connect-source"
                onClick={() => navigate(CONNECT_SOURCE_PATH)}
              >
                Connect a source
              </Button>
            )}
          </div>
        </header>

        {workbenchOpen ? (
          <div className="min-w-0" data-testid="log-sources-etch-workbench">
            <OcsfForgePanel />
          </div>
        ) : (
        <>
        {visibleNeedsYouItems.length > 0 && (
          <NeedsYouSection items={visibleNeedsYouItems} />
        )}

        {pendingReviewCount > 0 && (
          <Notice
            tone="warning"
            data-testid="etch-pending-reviews-notice"
            actions={
              <Button asChild variant="outline" size="sm" className="h-7 text-[11.5px]">
                <Link to="/settings/etch">Review proposals →</Link>
              </Button>
            }
          >
            <span className="font-mono tabular-nums font-medium">{pendingReviewCount}</span>{' '}
            etch parser change {pendingReviewCount === 1 ? 'proposal awaits' : 'proposals await'} review before promotion.
          </Notice>
        )}

        <section aria-label="All sources" className="space-y-3 min-w-0">
          <Toolbar
            query={searchQuery}
            onQueryChange={setSearchQuery}
            filter={filter}
            onFilterChange={setFilter}
            stats={stats}
            unknown={!!logSourcesError}
            connectUnknown={!connectStatusReady}
          />

          <div className="min-w-0" data-testid="log-sources-table-region">
          {loading ? (
            <div className="flex items-center justify-center py-16">
              <LoadingIcon className="w-6 h-6 text-muted-foreground" />
            </div>
          ) : logSourcesError ? (
            <LoadErrorBanner what="log sources" error={logSourcesError} onRetry={refetch} className="my-4" />
          ) : filtered.length === 0 && canViewLogSources ? (
            <EmptyState
              hasQuery={!!searchQuery || filter !== 'all'}
              canCreate={canCreate}
              onNew={() => navigate(CONNECT_SOURCE_PATH)}
              onBrowse={() => navigate('/ingestion/log-sources/repositories')}
            />
          ) : filtered.length > 0 ? (
            <MasterDetailLayout
              itemIds={visibleIds}
              selectedId={selectedSource?.id ?? null}
              onSelectId={setSelectedSourceId}
              onCloseInspector={() => setSelectedSourceId(null)}
              keyboardEnabled={
                !deleteDialogOpen && !deployDialogOpen && !undeployDialogOpen && !toggleDialogOpen
              }
              inspector={
                selectedSource ? (
                  <LogSourceInspectorCard
                    source={selectedSource}
                    connect={connectById.get(selectedSource.id)}
                    attention={attentionBySource.get(selectedSource.id)}
                    savedSession={savedSessionBySource.get(selectedSource.id)}
                    driftInfo={driftBySourceId.get(selectedSource.id)}
                    matchedParser={etchParserBySourceId.get(selectedSource.id)}
                    canEdit={canEdit}
                    canDeploy={canDeploy}
                    canDelete={canDelete}
                    canViewParsers={canViewParsers}
                    onClose={() => setSelectedSourceId(null)}
                    onToggle={handleOpenToggle}
                    onDeploy={handleOpenDeploy}
                    onUndeploy={handleOpenUndeploy}
                    onDelete={handleDeleteClick}
                    onInspectFull={() =>
                      navigate(`/ingestion/log-sources/${encodeURIComponent(selectedSource.id)}`)
                    }
                  />
                ) : null
              }
            >
              <div className="min-w-0">
                <LogSourceTable
                  rows={visibleRows}
                  selectedId={selectedSource?.id ?? null}
                  onSelect={(ls) =>
                    setSelectedSourceId((prev) => (prev === ls.id ? null : ls.id))
                  }
                  connectById={connectById}
                  connectStatusLoading={connectStatusLoading}
                  connectStatusError={connectStatusError}
                  attentionBySource={attentionBySource}
                  savedSessionBySource={savedSessionBySource}
                  driftBySourceId={driftBySourceId}
                  driftPolicy={driftPolicy}
                  restrictedSet={restrictedSet}
                  canEdit={canEdit}
                />
                <div
                  data-testid="log-sources-summary-footer"
                  className="mt-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-[12.5px] text-muted-foreground"
                >
                  <div className="flex items-center gap-3 tabular-nums">
                    <span>
                      Showing{' '}
                      <span className="font-mono text-foreground">{filtered.length}</span>{' '}
                      of <span className="font-mono text-foreground">{stats.total}</span>
                    </span>
                    {(filter !== 'all' || searchQuery.trim() !== '') && filtered.length < stats.total && (
                      <button
                        type="button"
                        onClick={() => {
                          setFilter('all');
                          setSearchQuery('');
                        }}
                        className="font-medium text-primary hover:underline"
                      >
                        Show all
                      </button>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11.5px] tabular-nums">
                    {rollingRatePerMin != null && (
                      <span data-testid="log-sources-rolling-rate" title="Sum of 60-minute rolling ingest rates across sources">
                        {formatRatePerMin(rollingRatePerMin)}
                      </span>
                    )}
                    <span>{formatCompactNumber(totalEvents24h)} ev / 24h</span>
                  </div>
                </div>
              </div>
            </MasterDetailLayout>
          ) : null}

          {canViewParsers && standaloneParsers.length > 0 && (
            <section className="mt-6 min-w-0" data-testid="standalone-etch-parsers">
              <div className="flex items-center flex-wrap gap-x-3 gap-y-1 py-1.5 border-b border-border text-[11px] text-muted-foreground">
                <div className="inline-flex items-center gap-1.5">
                  <h2 className="text-[12.5px] font-medium text-foreground">Standalone auto-forged parsers</h2>
                  <InfoTip label="About standalone auto-forged parsers">
                    Active Etch parsers synthesized for incoming log shapes that do not yet have a dedicated Log Source entry.
                  </InfoTip>
                </div>
                <span className="tabular-nums">{standaloneParsers.length}</span>
              </div>
              <table className="w-full table-fixed text-[11.5px] tabular-nums">
                <thead>
                  <tr className="border-b border-border text-left text-[11px] text-muted-foreground">
                    <th className="py-1.5 pr-3 font-medium">Parser</th>
                    <th className="py-1.5 pr-3 font-medium w-[68px]">Status</th>
                    <th className="py-1.5 pr-3 font-medium w-[112px] hidden sm:table-cell">Drift</th>
                    <th className="py-1.5 pr-3 font-medium w-[44px] hidden md:table-cell">Rev</th>
                    <th className="py-1.5 pr-3 font-medium w-[116px] hidden xl:table-cell">Fingerprints</th>
                    <th className="py-1.5 pr-3 font-medium w-[92px] hidden xl:table-cell">Updated</th>
                    <th className="py-1.5 font-medium text-right w-[168px]">Manage</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {standaloneParsers.map((p) => {
                    const isDisabled = p.status === 'disabled';
                    const isParserDrifted = p.drift?.drifted === true;
                    const repairing = standaloneRepairingParser === p.parserName;
                    const toggling = standaloneTogglingParser === p.parserName;
                    const firstFp = p.fingerprints[0] ?? null;
                    const extraFp = Math.max(0, p.fingerprints.length - 1);
                    return (
                      <tr key={p.parserName} className="hover:bg-card/50" data-testid={`standalone-parser-row-${p.parserName}`}>
                        <td className="py-1.5 pr-3 font-mono text-[11.5px] text-foreground min-w-0">
                          <div className="truncate" title={p.parserName}>{p.parserName}</div>
                          {p.sourceType && p.sourceType !== p.parserName && (
                            <div className="text-[10.5px] text-muted-foreground truncate" title={p.sourceType}>
                              {p.sourceType}
                            </div>
                          )}
                        </td>
                        <td className="py-1.5 pr-3 text-[11px]">
                          <StatusText tone={isDisabled ? 'warning' : 'success'}>
                            {isDisabled ? 'Disabled' : 'Active'}
                          </StatusText>
                        </td>
                        <td className="py-1.5 pr-3 text-[11px] hidden sm:table-cell">
                          {isParserDrifted && p.drift ? (
                            <span className="inline-flex items-center gap-1 text-warning font-medium">
                              <span className="truncate">{driftReasonText(p.drift.snapshot, driftPolicy)}</span>
                              <InfoTip variant="inline" label={`About drift for ${p.parserName}`}>
                                Fallback {pctLabel(p.drift.snapshot.fallback_ratio)}, <Term nested id="unmapped-field">unmapped</Term> spike {pctLabel(p.drift.snapshot.unmapped_spike_ratio)}.
                              </InfoTip>
                            </span>
                          ) : p.drift ? (
                            <span className="text-success">Healthy</span>
                          ) : (
                            <span className="text-muted-foreground">-</span>
                          )}
                        </td>
                        <td className="py-1.5 pr-3 font-mono text-[11.5px] hidden md:table-cell">v{p.revision}</td>
                        <td
                          className="py-1.5 pr-3 font-mono text-[11px] text-muted-foreground hidden xl:table-cell"
                          title={p.fingerprints.length > 0 ? p.fingerprints.join(', ') : undefined}
                        >
                          {firstFp ? (
                            <div className="flex items-center gap-1 min-w-0">
                              <span className="truncate max-w-[82px]">{firstFp}</span>
                              {extraFp > 0 && <span className="shrink-0">+{extraFp}</span>}
                            </div>
                          ) : (
                            '-'
                          )}
                        </td>
                        <td className="py-1.5 pr-3 font-mono text-[11px] text-muted-foreground truncate hidden xl:table-cell" title={p.updatedTitle || undefined}>
                          {p.updatedLabel}
                        </td>
                        <td className="py-1.5 text-right">
                          <div className="inline-flex items-center gap-1">
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              className="h-6 px-2 text-[11px]"
                              onClick={() => {
                                setRevisionsAutoExpand(false);
                                setRevisionsParser(p.parserName);
                              }}
                              data-testid={`standalone-revisions-${p.parserName}`}
                            >
                              <History className="w-3 h-3 mr-1" strokeWidth={1.5} />
                              Revisions
                            </Button>
                            {isParserDrifted && p.drift && canEditParsers && (
                              <Button
                                type="button"
                                size="sm"
                                className="h-6 px-2 text-[11px]"
                                disabled={standaloneRepairMutation.isPending}
                                onClick={() => setStandaloneRepairTarget(p.drift!.snapshot)}
                              >
                                {repairing ? (
                                  <LoadingIcon className="w-3 h-3" />
                                ) : (
                                  <>
                                    <Wrench className="w-3 h-3 mr-1" strokeWidth={1.5} />
                                    Repair
                                  </>
                                )}
                              </Button>
                            )}
                            {canEditParsers && (
                              <DropdownMenu>
                                <DropdownMenuTrigger asChild>
                                  <button
                                    type="button"
                                    aria-label={`Actions for ${p.parserName}`}
                                    className="w-6 h-6 rounded-md flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-foreground/5 transition-colors"
                                  >
                                    <MoreHorizontal className="w-3.5 h-3.5" />
                                  </button>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent align="end" className="bg-card border-border">
                                  <DropdownMenuItem
                                    disabled={toggling}
                                    onClick={() =>
                                      standaloneToggleMutation.mutate({
                                        parserName: p.parserName,
                                        nextStatus: isDisabled ? 'active' : 'disabled',
                                      })
                                    }
                                    className="cursor-pointer"
                                  >
                                    {isDisabled ? (
                                      <>
                                        <PlayCircle className="w-3.5 h-3.5 mr-2" strokeWidth={1.5} />
                                        Enable
                                      </>
                                    ) : (
                                      <>
                                        <PauseCircle className="w-3.5 h-3.5 mr-2" strokeWidth={1.5} />
                                        Disable
                                      </>
                                    )}
                                  </DropdownMenuItem>
                                  <DropdownMenuSeparator />
                                  <DropdownMenuItem
                                    className="cursor-pointer text-destructive focus:text-destructive focus:bg-destructive/10"
                                    onClick={() => setStandaloneDeleteTarget(p.parserName)}
                                  >
                                    <Trash2 className="w-3.5 h-3.5 mr-2" strokeWidth={1.5} />
                                    Delete
                                  </DropdownMenuItem>
                                </DropdownMenuContent>
                              </DropdownMenu>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </section>
          )}
          </div>
        </section>
        </>
        )}

        <ConvertUnassignedDialog
          key={
            convertTarget
              ? convertTarget.kind === 'key'
                ? convertTarget.source.route_key
                : convertTarget.token.credential_id
              : 'none'
          }
          target={convertTarget}
          onClose={() => setConvertTarget(null)}
        />

        <ConfirmDialog
          open={sessionToDiscard !== null}
          onOpenChange={(open) => {
            if (!open && !discardingSession) setSessionToDiscard(null);
          }}
          title="Discard this setup?"
          description={
            sessionToDiscard && sessionToDiscard.user_id !== user?.id
              ? `This deletes the progress ${sessionToDiscard.user_name ?? 'another user'} saved. Any draft source they made stays in Log Sources.`
              : 'This deletes the progress you saved. Any draft source stays in Log Sources.'
          }
          confirmLabel="Discard"
          variant="warning"
          loading={discardingSession}
          onConfirm={() => void handleDiscardSession()}
        />

        <ConfirmDialog
          open={confirmForgeEntry !== null}
          onOpenChange={(open) => {
            if (!open) setConfirmForgeEntry(null);
          }}
          title={
            canEditParsers
              ? `Forge & publish parser for ${confirmForgeEntry?.source_hint || confirmForgeEntry?.fingerprint || ''}?`
              : `Build draft parser for ${confirmForgeEntry?.source_hint || confirmForgeEntry?.fingerprint || ''}?`
          }
          description={
            <>
              Buffered samples for{' '}
              <span className="font-mono text-foreground">{confirmForgeEntry?.fingerprint}</span> will be synthesized
              using{' '}
              <span className="font-medium text-foreground">
                {forgeProviderSummary
                  ? `${forgeProviderSummary.modeLabel} (${forgeProviderSummary.detail})`
                  : 'the active etch synthesis backend'}
              </span>
              {canEditParsers
                ? ' and published live to ingest nodes if all 5 OCSF verification gates pass.'
                : ' as a draft for review.'}{' '}
              Use Add source or the Etch workbench to preview samples or choose offline mode first.
            </>
          }
          confirmLabel={canEditParsers ? 'Forge & publish' : 'Build draft'}
          onConfirm={() => {
            if (confirmForgeEntry) {
              const targetEntry = confirmForgeEntry;
              setConfirmForgeEntry(null);
              void handleForgeQuarantined(targetEntry);
            }
          }}
        />

        <EtchRevisionsSheet
          parserName={revisionsParser}
          initialRevision={urlEtchRevision}
          autoExpandCurrent={revisionsAutoExpand}
          canEdit={canEditParsers}
          matchingLogSource={matchingSourceForRevisions}
          onClose={closeRevisionsSheet}
        />

        <ConfirmDialog
          open={standaloneRepairTarget !== null}
          onOpenChange={(open) => {
            if (!open) setStandaloneRepairTarget(null);
          }}
          title={`Repair & publish ${standaloneRepairTarget?.parser_name ?? ''}?`}
          description={
            <>
              Runs golden-sample regression-gated drift repair for{' '}
              <span className="font-mono text-foreground font-medium">
                {standaloneRepairTarget?.parser_name}
              </span>{' '}
              using{' '}
              <span className="font-medium text-foreground">
                {forgeProviderSummary
                  ? `${forgeProviderSummary.modeLabel} (${forgeProviderSummary.detail})`
                  : 'the active etch synthesis backend'}
              </span>{' '}
              and publishes live if all 5 <Term id="ocsf">OCSF</Term> gates and golden tests pass (v1 stays live if any gate blocks). Open the Etch workbench to preview a dry repair first.
            </>
          }
          confirmLabel="Repair & publish"
          loading={standaloneRepairMutation.isPending}
          onConfirm={() => {
            if (standaloneRepairTarget) {
              const snap = standaloneRepairTarget;
              setStandaloneRepairTarget(null);
              standaloneRepairMutation.mutate(snap);
            }
          }}
        />

        <ConfirmDialog
          open={standaloneDeleteTarget !== null}
          onOpenChange={(open) => {
            if (!open) setStandaloneDeleteTarget(null);
          }}
          title={`Delete forged parser ${standaloneDeleteTarget ?? ''}?`}
          description={
            <>
              This archives a final immutable deletion marker in PostgreSQL, removes{' '}
              <span className="font-mono text-foreground font-medium">{standaloneDeleteTarget}</span> from active routing,
              and notifies all configured ingest nodes.
            </>
          }
          confirmLabel="Delete Parser"
          variant="danger"
          loading={standaloneDeleteMutation.isPending}
          onConfirm={() => {
            if (standaloneDeleteTarget) standaloneDeleteMutation.mutate(standaloneDeleteTarget);
          }}
        />

        <DeleteDialog
          open={deleteDialogOpen}
          onOpenChange={(open) => {
            setDeleteDialogOpen(open);
            if (!open) {
              setLogSourceToDelete(null);
              setAssociatedRoutingRules([]);
            }
          }}
          logSource={logSourceToDelete}
          checking={checkingAssociatedRules}
          associatedRules={associatedRoutingRules}
          onConfirm={handleDelete}
        />

        <ConfirmDialog
          open={deployDialogOpen}
          onOpenChange={setDeployDialogOpen}
          title="Deploy Log Source"
          description={
            logSourceToAction
              ? `Deploy "${logSourceToAction.name}"? spool ingest will start processing this source immediately.`
              : ''
          }
          confirmLabel="Deploy"
          onConfirm={handleDeploy}
        />

        <ConfirmDialog
          open={undeployDialogOpen}
          onOpenChange={setUndeployDialogOpen}
          title="Undeploy Log Source"
          description={
            logSourceToAction
              ? `Undeploy "${logSourceToAction.name}"? Ingestion stops immediately.`
              : ''
          }
          confirmLabel="Undeploy"
          variant="warning"
          onConfirm={handleUndeploy}
        />

        <ConfirmDialog
          open={toggleDialogOpen}
          onOpenChange={setToggleDialogOpen}
          title={logSourceToAction?.enabled ? 'Disable Log Source' : 'Enable Log Source'}
          description={
            logSourceToAction
              ? logSourceToAction.enabled
                ? `Disable "${logSourceToAction.name}"? ${
                    logSourceToAction.deployed
                      ? 'The ingest pipeline keeps the parser running until you undeploy.'
                      : ''
                  }`.trim()
                : `Enable "${logSourceToAction.name}"?`
              : ''
          }
          confirmLabel={logSourceToAction?.enabled ? 'Disable' : 'Enable'}
          variant={logSourceToAction?.enabled ? 'warning' : 'default'}
          onConfirm={handleToggle}
        />
      </LogSourcesPageShell>
    </TooltipProvider>
  );
}

/** The source's source_type or any claimed route key is in the registry. */
function isRestrictedSource(
  ls: { name?: string | null; source_type: string; match_values?: string[] | null },
  restricted: Set<string>,
): boolean {
  if (restricted.size === 0) return false;
  const matchValues = (ls.match_values ?? []).map((v) => v.trim()).filter((v) => v.length > 0);
  const safeName = matchValues.length === 0 ? safeNonBlankLogSourceName(ls.name) : null;
  const claimed = matchValues.length > 0 ? matchValues : safeName ? [safeName] : [];
  const keys = [ls.source_type, ...claimed];
  return keys.some((k) => restricted.has(k.trim().toLowerCase()));
}

// ----- Toolbar -----

function Toolbar({
  query,
  onQueryChange,
  filter,
  onFilterChange,
  stats,
  unknown = false,
  connectUnknown = false,
}: {
  query: string;
  onQueryChange: (v: string) => void;
  filter: FilterId;
  onFilterChange: (id: FilterId) => void;
  stats: {
    total: number;
    receiving: number;
    quiet: number;
    neverSent: number;
    paused: number;
    deployed: number;
    ready: number;
    warn: number;
    drifted: number;
    draft: number;
  };
  unknown?: boolean;
  connectUnknown?: boolean;
}) {
  // Primary partition pills ALWAYS reconcile mathematically:
  // receiving + quiet + neverSent + paused === total.
  const partitionItems: Array<{ id: FilterId; label: string; count: number; needsConnect?: boolean }> = [
    { id: 'all', label: 'All', count: stats.total },
    { id: 'receiving', label: 'Receiving', count: stats.receiving, needsConnect: true },
    { id: 'quiet', label: 'Quiet', count: stats.quiet, needsConnect: true },
    { id: 'never_sent', label: 'Never sent', count: stats.neverSent, needsConnect: true },
    ...(stats.paused > 0 ? [{ id: 'paused' as const, label: 'Paused', count: stats.paused }] : []),
  ];
  const exceptionItems: Array<{ id: FilterId; label: string; count: number; warnWhenNonZero: boolean }> = [
    ...(stats.warn > 0 || filter === 'warn'
      ? [{ id: 'warn' as const, label: 'Pending deploy', count: stats.warn, warnWhenNonZero: true }]
      : []),
    ...(stats.drifted > 0 || filter === 'drifted'
      ? [{ id: 'drifted' as const, label: 'Drifted', count: stats.drifted, warnWhenNonZero: true }]
      : []),
    // Surface URL/pivt lifecycle filters whenever active so filtered views always show an active pill.
    ...(filter === 'deployed'
      ? [{ id: 'deployed' as const, label: 'Deployed', count: stats.deployed, warnWhenNonZero: false }]
      : []),
    ...(filter === 'ready'
      ? [{ id: 'ready' as const, label: 'Ready', count: stats.ready, warnWhenNonZero: false }]
      : []),
    ...(filter === 'draft'
      ? [{ id: 'draft' as const, label: 'Draft', count: stats.draft, warnWhenNonZero: false }]
      : []),
  ];

  const renderPill = (it: { id: FilterId; label: string; count: number; warnWhenNonZero?: boolean; needsConnect?: boolean }) => {
    const countUnknown = unknown || (Boolean(it.needsConnect) && connectUnknown);
    const warnHighlight = Boolean(it.warnWhenNonZero) && !countUnknown && it.count > 0;
    const active = filter === it.id;
    return (
      <button
        key={it.id}
        type="button"
        aria-pressed={active}
        onClick={() => onFilterChange(it.id)}
        data-warn={warnHighlight ? 'true' : undefined}
        data-testid={`log-sources-filter-${it.id}`}
        className={cn(
          'inline-flex h-9 items-center gap-1.5 rounded-md px-3 text-[13px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
          warnHighlight
            ? active
              ? 'bg-warning/15 font-medium text-warning'
              : 'text-warning hover:bg-warning/10'
            : active
              ? 'bg-muted font-medium text-foreground'
              : 'text-muted-foreground hover:bg-muted/40 hover:text-foreground',
        )}
      >
        <span>{it.label}</span>
        <span
          className={cn(
            'tabular-nums',
            warnHighlight
              ? 'text-warning'
              : active
                ? 'text-foreground/85'
                : 'text-muted-foreground',
          )}
        >
          {countUnknown ? '-' : it.count}
        </span>
      </button>
    );
  };

  return (
    <div className="shrink-0 flex flex-wrap items-center gap-3 min-w-0">
      <div className="w-full sm:w-[280px] min-w-0">
        <Input
          type="search"
          value={query}
          onChange={(e) => onQueryChange(e.target.value)}
          placeholder="Search sources"
          aria-label="Search sources"
          className="h-9 w-full text-[13px] bg-background border-border"
        />
      </div>
      <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Filter log sources">
        {partitionItems.map(renderPill)}
        {exceptionItems.length > 0 && (
          <>
            <span aria-hidden="true" className="mx-1 h-4 w-px bg-border" />
            {exceptionItems.map(renderPill)}
          </>
        )}
      </div>
    </div>
  );
}

// ----- Table -----

function LogSourceTable({
  rows,
  selectedId,
  onSelect,
  connectById,
  connectStatusLoading,
  connectStatusError,
  attentionBySource,
  savedSessionBySource,
  driftBySourceId,
  driftPolicy,
  restrictedSet,
  canEdit,
}: {
  rows: LogSource[];
  selectedId: string | null;
  onSelect: (ls: LogSource) => void;
  connectById: Map<string, LogSourceConnectStatus>;
  connectStatusLoading: boolean;
  connectStatusError: boolean;
  attentionBySource?: Map<string, DeliveryAttention[]>;
  savedSessionBySource?: Map<string, AddFeedSessionSummary>;
  driftBySourceId: Map<string, MatchedDriftInfo>;
  driftPolicy: ForgeDriftPolicy;
  restrictedSet: Set<string>;
  canEdit: boolean;
}) {
  return (
    <div className="@container/table min-w-0 overflow-x-auto">
      <table className="w-full table-fixed text-[13px]">
        <thead>
          <tr className="border-b border-border text-left text-[12px] text-muted-foreground">
            <th className="font-normal py-2.5 pr-4 w-[24%]">Source</th>
            <th className="font-normal py-2.5 pr-4 w-[13%] @max-[860px]/table:hidden">Arrives by</th>
            <th className="font-normal py-2.5 pr-4 w-[25%] @max-[720px]/table:hidden">Last 24 hours</th>
            <th className="font-normal py-2.5 pr-4 w-[11%] @max-[920px]/table:hidden">Last event</th>
            <th className="font-normal py-2.5 pr-4 w-[8%] @max-[1020px]/table:hidden">Parsed</th>
            <th className="font-normal py-2.5 w-[19%]">State</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border/60">
          {rows.map((ls) => (
            <LogSourceRow
              key={ls.id}
              source={ls}
              isSelected={selectedId === ls.id}
              onSelect={() => onSelect(ls)}
              connect={connectById.get(ls.id)}
              connectStatusLoading={connectStatusLoading}
              connectStatusError={connectStatusError}
              attention={attentionBySource?.get(ls.id)}
              savedSession={savedSessionBySource?.get(ls.id)}
              driftInfo={driftBySourceId.get(ls.id)}
              driftPolicy={driftPolicy}
              restricted={isRestrictedSource(ls, restrictedSet)}
              canEdit={canEdit}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function LogSourceRow({
  source,
  isSelected,
  onSelect,
  connect,
  connectStatusLoading,
  connectStatusError,
  attention,
  savedSession,
  driftInfo,
  driftPolicy,
  restricted,
  canEdit,
}: {
  source: LogSource;
  isSelected: boolean;
  onSelect: () => void;
  connect?: LogSourceConnectStatus;
  connectStatusLoading: boolean;
  connectStatusError: boolean;
  attention?: DeliveryAttention[];
  /** NAN-6112: this user's saved Add Feed progress on the draft. */
  savedSession?: AddFeedSessionSummary;
  driftInfo?: MatchedDriftInfo;
  driftPolicy: ForgeDriftPolicy;
  restricted: boolean;
  canEdit: boolean;
}) {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const highlighted = params.get('highlight') === source.id;
  const status = deriveStatus(source);
  const deployJob = useDeployJob(source.id, { fetchOnMount: false });
  const pending = derivePendingDeploy(source);
  const transportLabel = logSourceTransportLabel(source);
  const notParsed = receivingWithoutParser(source, connect);

  const slugLabel = logSourceSlugLabel(source, connect);
  const slugDiffers = Boolean(slugLabel) && slugLabel !== source.name;
  const smart = smartStatePresentation(source, connect);
  const parsed = formatParsedPct(connect?.recent_parsed_pct ?? connect?.parsed_pct, notParsed);

  return (
    <tr
      data-testid="log-source-row"
      data-selected={isSelected ? 'true' : 'false'}
      data-highlighted={highlighted || undefined}
      className={cn(
        'cursor-pointer group transition-colors',
        isSelected ? 'bg-primary/[0.08] hover:bg-primary/[0.10]' : 'hover:bg-card/50',
        highlighted && 'bg-accent outline outline-1 outline-primary -outline-offset-1',
      )}
      onClick={onSelect}
      onDoubleClick={() => navigate(`/ingestion/log-sources/${source.id}`)}
    >
      {/* Source */}
      <td className="pr-4 py-3 align-middle min-w-0">
        <div className="min-w-0">
          <div className="flex items-center gap-2 min-w-0">
            <Link
              to={`/ingestion/log-sources/${source.id}`}
              onClick={(e) => e.stopPropagation()}
              data-testid={!slugDiffers ? 'log-source-slugs' : undefined}
              className={cn(
                'truncate text-foreground hover:text-primary transition-colors',
                !slugDiffers ? 'font-mono text-[13px]' : 'text-[13px] font-medium',
              )}
              title={source.name}
            >
              {source.name}
            </Link>
            {attention && attention.length > 0 && <DeliveryAttentionBadge items={attention} />}
            {pending && (
              <Tooltip>
                <TooltipTrigger asChild>
                  <button
                    type="button"
                    onClick={(e) => e.stopPropagation()}
                    aria-label="Unapplied edits"
                    className="shrink-0 inline-flex items-center text-warning"
                  >
                    <AlertTriangle className="w-3 h-3" />
                  </button>
                </TooltipTrigger>
                <TooltipContent side="top" sideOffset={6} collisionPadding={8} className="text-[11px]">
                  Edits since the last deploy haven&apos;t been applied to the ingest pipeline yet.
                </TooltipContent>
              </Tooltip>
            )}
            {restricted && (
              <Tooltip>
                <TooltipTrigger asChild>
                  <button
                    type="button"
                    onClick={(e) => e.stopPropagation()}
                    aria-label="Restricted source"
                    className="shrink-0 inline-flex items-center text-warning"
                  >
                    <EyeOff className="w-3 h-3" />
                  </button>
                </TooltipTrigger>
                <TooltipContent side="top" sideOffset={6} collisionPadding={8} className="text-[11px] max-w-[280px]">
                  Only admins and groups granted this source type can see its events.
                  Manage in Settings → Source Visibility.
                </TooltipContent>
              </Tooltip>
            )}
          </div>
          {slugDiffers && (
            <div
              className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground"
              data-testid="log-source-slugs"
              title={slugLabel}
            >
              {slugLabel}
            </div>
          )}
        </div>
      </td>

      {/* Arrives by */}
      <td className="py-3 pr-4 align-middle @max-[860px]/table:hidden">
        <span className="block truncate text-[13px] text-muted-foreground" title={transportLabel}>
          {transportLabel}
        </span>
      </td>

      {/* Last 24 hours */}
      <td className="py-3 pr-4 align-middle @max-[720px]/table:hidden">
        <div className="flex items-center gap-3.5 min-w-0">
          <SourceSparkline
            buckets={connect?.hourly_24h}
            healthState={smart?.key === 'draft' || smart?.key === 'fallback' ? null : smart?.key}
            width={112}
            height={20}
            label={`${source.name} 24 hour trend`}
          />
          <div className="min-w-0" data-testid="ingest-summary">
            {connect ? (
              <span className="font-mono text-[12.5px] tabular-nums text-foreground whitespace-nowrap">
                {formatCompactNumber(connect.events_24h)}
                <span className="sr-only"> ev</span>
              </span>
            ) : (
              <span className="font-mono text-[12.5px] text-muted-foreground/70">-</span>
            )}
          </div>
        </div>
      </td>

      {/* Last event */}
      <td className="py-3 pr-4 align-middle @max-[920px]/table:hidden">
        <span
          className={cn(
            'block truncate font-mono text-[12.5px] tabular-nums',
            connect?.last_seen ? 'text-foreground/90' : 'text-muted-foreground',
          )}
          title={connect?.last_seen ?? undefined}
        >
          {formatLastEvent(connect?.last_seen)}
        </span>
      </td>

      {/* Parsed */}
      <td className="py-3 pr-4 align-middle @max-[1020px]/table:hidden">
        <span
          data-testid="row-parsed-pct"
          className={cn(
            'font-mono text-[12.5px] tabular-nums',
            parsed.tone === 'danger'
              ? 'text-destructive'
              : parsed.tone === 'warning'
                ? 'text-warning'
                : parsed.tone === 'success'
                  ? 'text-foreground/90'
                  : 'text-muted-foreground',
          )}
        >
          {parsed.text}
        </span>
      </td>

      {/* State */}
      <td className="py-3 align-middle">
        {(() => {
          const isLifecycleState =
            source.enabled &&
            (status === 'draft' ||
              (!source.deployed && !notParsed && !(connect && connect.events_24h > 0)));
          if (isLifecycleState) {
            return (
              <div className="space-y-0.5">
                <StatusBadge
                  notParsed={notParsed}
                  status={status}
                  validated={source.validated}
                  validationError={source.validation_error}
                  stale={connect?.state === 'no_recent_data'}
                />
                {connect && (
                  <div
                    className="text-[11px] text-muted-foreground"
                    data-testid="connect-line"
                    data-state={connect.state}
                  >
                    {CONNECT_STATE_LABEL[connect.state]}
                  </div>
                )}
              </div>
            );
          }
          if (!source.enabled) {
            return (
              <span
                data-testid={connect ? 'connect-line' : 'row-smart-state'}
                data-state={connect?.state}
                data-health-state="paused"
                className="text-[13px] text-muted-foreground"
              >
                Paused
              </span>
            );
          }
          if (!connect && (connectStatusLoading || connectStatusError)) {
            return (
              <span
                className="text-[12px] text-muted-foreground"
                data-testid="row-connect-status-unavailable"
              >
                {connectStatusLoading ? 'Checking…' : 'Status unavailable'}
              </span>
            );
          }
          if (smart) {
            const stateHref =
              smart.key === 'silent_unexpected'
                ? `/ingestion/log-sources/${encodeURIComponent(source.id)}`
                : smart.key === 'not_parsed' && canEdit
                  ? `${ADD_DATA_PATH}?source_id=${encodeURIComponent(source.id)}&stage=parse`
                  : null;
            return (
              <div
                data-testid="row-smart-state"
                data-health-state={smart.key}
                title={connect?.health_reason ?? undefined}
              >
                <div
                  data-testid={connect ? 'connect-line' : undefined}
                  data-state={connect?.state}
                >
                  {stateHref ? (
                    <Link
                      to={stateHref}
                      onClick={(e) => e.stopPropagation()}
                      className="text-[13px] font-medium text-primary hover:underline"
                    >
                      {smart.label}
                    </Link>
                  ) : (
                    <span
                      className={cn(
                        'text-[13px]',
                        smart.tone === 'success'
                          ? 'text-success'
                          : smart.tone === 'warning'
                            ? 'text-warning'
                            : smart.tone === 'danger'
                              ? 'text-destructive'
                              : 'text-muted-foreground',
                      )}
                    >
                      {smart.label}
                    </span>
                  )}
                </div>
              </div>
            );
          }
          return (
            <StatusBadge
              notParsed={notParsed}
              status={status}
              validated={source.validated}
              validationError={source.validation_error}
              stale={connect?.state === 'no_recent_data'}
            />
          );
        })()}
        {deployJob && (
          <span
            data-testid="row-deploy-job"
            className="block mt-0.5 text-[11px] font-mono text-muted-foreground truncate"
            title={deployJob.message ?? undefined}
          >
            {isTerminal(deployJob) ? stateLabel(deployJob) : phaseLabel(deployJob.phase)}
          </span>
        )}
        {driftInfo?.drifted && (
          <div className="mt-0.5 flex items-center gap-1.5" data-testid={`row-drift-${source.id}`}>
            <span className="text-[11.5px] text-warning truncate">
              {driftReasonText(driftInfo.snapshot, driftPolicy)}
            </span>
            <Link
              to={`/ingestion/log-sources/${encodeURIComponent(source.id)}?tab=forge`}
              onClick={(e) => e.stopPropagation()}
              className="shrink-0 text-[12px] font-medium text-primary hover:underline"
              data-testid="row-repair-drift"
            >
              Repair
            </Link>
          </div>
        )}
        {status === 'draft' && (
          <Link
            to={
              savedSession
                ? resumeHref(savedSession)
                : `/ingestion/log-sources/new?source_id=${encodeURIComponent(source.id)}&stage_hint=${connect && connect.events_24h > 0 ? 'parse' : 'connect'}`
            }
            onClick={(e) => e.stopPropagation()}
            className="block mt-0.5 text-[12.5px] font-medium text-primary hover:underline"
            data-testid="continue-setup"
          >
            Finish setup
          </Link>
        )}
      </td>
    </tr>
  );
}

const INGEST_HEALTH_DOT: Record<string, string> = {
  receiving: 'bg-success',
  receiving_unparsed: 'bg-warning',
  no_recent_data: 'bg-warning',
  awaiting_data: 'bg-muted-foreground/40',
  disabled: 'bg-muted-foreground/40',
};

function StatusBadge({
  status,
  validated,
  validationError,
  notParsed,
  stale,
}: {
  notParsed?: boolean;
  status: DerivedStatus;
  validated: boolean;
  validationError?: string;
  stale?: boolean;
}) {
  if (notParsed && status !== 'draft') {
    return (
      <span className="text-[12.5px] text-warning">
        Receiving (<Term id="raw-passthrough">not parsed</Term>)
      </span>
    );
  }
  if (status === 'draft') {
    return <span className="text-[12.5px] text-muted-foreground">Draft</span>;
  }
  if (!validated) {
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <button
            type="button"
            onClick={(e) => e.stopPropagation()}
            className="inline-flex items-center gap-1 text-[12.5px] font-medium text-warning"
          >
            Unvalidated
          </button>
        </TooltipTrigger>
        {validationError && (
          <TooltipContent side="top" sideOffset={6} collisionPadding={8} className="text-[11px] max-w-[320px]">
            {validationError}
          </TooltipContent>
        )}
      </Tooltip>
    );
  }
  if (status === 'deployed') {
    if (stale) {
      return <span className="text-[12.5px] text-warning">Stale</span>;
    }
    return <span className="text-[12.5px] text-muted-foreground">Deployed</span>;
  }
  if (status === 'paused') {
    return <span className="text-[12.5px] text-muted-foreground">Paused</span>;
  }
  return <span className="text-[12.5px] text-foreground/80">Ready (not deployed)</span>;
}

// ----- Empty state -----

function EmptyState({
  hasQuery,
  canCreate,
  onNew,
  onBrowse,
}: {
  hasQuery: boolean;
  canCreate: boolean;
  onNew: () => void;
  onBrowse: () => void;
}) {
  if (hasQuery) {
    return (
      <Empty
        icon={Rss}
        className="py-16"
        title="No matching log sources"
        description="Try a different search or filter."
      />
    );
  }
  return (
    <Empty icon={Rss} className="py-20" title="No log sources yet">
      <Button variant="outline" size="sm" className="h-9 px-3.5 text-[13px]" onClick={onBrowse}>
        Browse repositories
      </Button>
      {canCreate && (
        <Button size="sm" className="h-9 px-4 text-[13px]" onClick={onNew}>
          Connect a source
        </Button>
      )}
    </Empty>
  );
}

// ----- Confirmation dialogs -----

function DeleteDialog({
  open,
  onOpenChange,
  logSource,
  checking,
  associatedRules,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  logSource: LogSource | null;
  checking: boolean;
  associatedRules: Array<{ configId: string; configName: string; ruleId: string; matchValue: string }>;
  onConfirm: () => void;
}) {
  return (
    <ConfirmDialog
      open={open}
      onOpenChange={onOpenChange}
      className="max-w-lg"
      title="Delete log source"
      description={<>Delete "{logSource?.name}"? This action cannot be undone.</>}
      confirmLabel="Delete"
      variant="danger"
      confirmDisabled={checking}
      onConfirm={onConfirm}
    >
      {logSource?.deployed || checking || associatedRules.length > 0 ? (
        <div className="space-y-3">
          {logSource?.deployed && (
            <div className="text-[11.5px] text-warning">
              This log source is currently deployed. It will be undeployed first.
            </div>
          )}
          {checking ? (
            <div className="flex items-center gap-2 text-[11.5px] text-muted-foreground">
              <LoadingIcon className="h-3.5 w-3.5" />
              Checking for associated <Term id="routing-rule">routing rules</Term>…
            </div>
          ) : associatedRules.length > 0 ? (
            <Notice
              tone="info"
              icon={<Network className="h-4 w-4" strokeWidth={1.5} />}
              title={
                <>
                  {associatedRules.length} routing rule{associatedRules.length > 1 ? 's' : ''} route to this log source
                </>
              }
            >
              <ul className="mt-1.5 text-[11px] text-foreground/80 list-disc list-inside space-y-0.5">
                {associatedRules.slice(0, 5).map((rule, idx) => (
                  <li key={`${rule.ruleId}-${idx}`} className="font-mono">
                    {rule.configName}: {rule.matchValue}
                  </li>
                ))}
                {associatedRules.length > 5 && (
                  <li className="text-muted-foreground">…and {associatedRules.length - 5} more</li>
                )}
              </ul>
              <div className="mt-2 text-[11px] text-muted-foreground">
                These routing rules continue to exist but logs will have no parser.
              </div>
            </Notice>
          ) : null}
        </div>
      ) : null}
    </ConfirmDialog>
  );
}

export default LogSources;
