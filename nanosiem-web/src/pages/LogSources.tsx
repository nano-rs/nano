// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useMemo, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Eye,
  EyeOff,
  MoreHorizontal,
  Network,
  Pencil,
  Plus,
  Power,
  RefreshCw,
  Rocket,
  Rss,
  Search,
  Trash2,
  Zap,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { Button } from '@/components/ui/button';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { StatusText } from '@/components/ui/status-text';
import { LoadErrorBanner } from '@/components/ui/load-error-banner';
import { Input } from '@/components/ui/input';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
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
  useIngestionHistory,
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
import { IngestionActivityChart } from '@/components/log-sources/IngestionActivityChart';
import { ADD_DATA_PATH } from '@/lib/add-data-sources';
import { formatCompactNumber, formatRelativeCompact } from '@/lib/date-utils';
import { logSourceSlugLabel, receivingWithoutParser } from '@/lib/log-source-lanes';
import { UnassignedSources } from '@/components/log-sources/UnassignedSources';
import { InProgressSetups } from '@/components/add-data/InProgressSetups';
import { resumeHref, useMyAddFeedSessions } from '@/components/add-data/add-feed-session-links';
import type { AddFeedSessionSummary } from '@/lib/api/add-feed-sessions';
import {
  CONNECT_STATE_LABEL,
  CONNECT_STATUS_QUERY_KEY,
  type LogSourceConnectStatus,
} from '@/lib/api/log-source-connect';
import { logSourceTransportLabel } from '@/lib/log-source-transports';
import { cn } from '@/lib/utils';
import { descriptionSummary } from '@/lib/description-summary';
import { Term } from '@/components/ui/term';

type DerivedStatus = 'deployed' | 'ready' | 'paused' | 'draft';
type FilterId = 'all' | 'deployed' | 'ready' | 'warn' | 'draft';

function parseFilterParam(raw: string | null): FilterId {
  if (raw === 'deployed' || raw === 'ready' || raw === 'warn' || raw === 'draft') return raw;
  return 'all';
}

function deriveStatus(ls: LogSource): DerivedStatus {
  // NAN-1920: a wizard draft (never deployed, still being built) is the most
  // fundamental state — it takes precedence over enabled/deployed derivation.
  if (ls.lifecycle_status === 'draft') return 'draft';
  if (!ls.enabled) return 'paused';
  if (ls.deployed) return 'deployed';
  return 'ready';
}

function derivePendingDeploy(ls: LogSource): boolean {
  if (!ls.deployed || !ls.deployed_at || !ls.updated_at) return false;
  return new Date(ls.updated_at) > new Date(ls.deployed_at);
}


export function LogSources() {
  useDocumentTitle('Log Sources');
  const { toast } = useToast();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { hasPermission } = useAuth();

  const { data: logSources, loading, error: logSourcesError, refetch } = useLogSources();
  const {
    data: ingestionHistory,
    loading: ingestionHistoryLoading,
    error: ingestionHistoryError,
    refetch: refetchIngestionHistory,
  } = useIngestionHistory(24);
  const { mutate: deleteLogSource } = useDeleteLogSource();
  const { mutate: toggleLogSource } = useToggleLogSource();
  const { mutate: deployLogSource } = useDeployLogSource();
  const { mutate: undeployLogSource } = useUndeployLogSource();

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
  const { data: connectStatuses } = useQuery({
    queryKey: CONNECT_STATUS_QUERY_KEY,
    queryFn: () => api.logSourceConnect.listStatus(),
    refetchInterval: 30_000,
    retry: 1,
  });
  const connectById = useMemo(
    () => new Map((connectStatuses ?? []).map((c) => [c.source_id, c])),
    [connectStatuses],
  );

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
  // returns to the exact step instead of guessing one.
  const { data: savedSessions } = useMyAddFeedSessions();
  const savedSessionBySource = useMemo(() => {
    const bySource = new Map<string, AddFeedSessionSummary>();
    for (const s of savedSessions?.sessions ?? []) if (s.log_source_id && !bySource.has(s.log_source_id)) bySource.set(s.log_source_id, s);
    return bySource;
  }, [savedSessions]);

  const [searchParams, setSearchParams] = useSearchParams();
  const searchQuery = searchParams.get('q') ?? '';
  const filter = parseFilterParam(searchParams.get('status'));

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

  // Routing-rule guard before delete
  const [associatedRoutingRules, setAssociatedRoutingRules] = useState<
    Array<{ configId: string; configName: string; ruleId: string; matchValue: string }>
  >([]);
  const [checkingAssociatedRules, setCheckingAssociatedRules] = useState(false);

  const sources = logSources ?? [];

  const stats = useMemo(() => {
    let deployed = 0;
    let ready = 0;
    let warn = 0;
    let draft = 0;
    for (const ls of sources) {
      const status = deriveStatus(ls);
      if (status === 'deployed') deployed += 1;
      else if (status === 'ready') ready += 1;
      else if (status === 'draft') draft += 1;
      if (derivePendingDeploy(ls)) warn += 1;
    }
    return { total: sources.length, deployed, ready, warn, draft };
  }, [sources]);

  const exceptionStats = useMemo(() => {
    let unparsed = 0;
    let attention = 0;
    for (const ls of sources) {
      if (receivingWithoutParser(ls, connectById.get(ls.id)) && deriveStatus(ls) !== 'draft') {
        unparsed += 1;
      }
      if ((attentionBySource.get(ls.id)?.length ?? 0) > 0) {
        attention += 1;
      }
    }
    return { unparsed, attention };
  }, [sources, connectById, attentionBySource]);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return sources.filter((ls) => {
      const status = deriveStatus(ls);
      if (filter === 'deployed' && status !== 'deployed') return false;
      if (filter === 'ready' && status !== 'ready') return false;
      if (filter === 'draft' && status !== 'draft') return false;
      if (filter === 'warn' && !derivePendingDeploy(ls)) return false;
      if (!q) return true;
      const hay = [ls.name, ls.description, ls.vendor, ls.product, ls.source_type, ls.namespace]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [sources, searchQuery, filter]);

  const pivtActions = useMemo(
    () => [
      definePivtAction<{ filter?: FilterId; search?: string }>({
        name: 'log_sources.filter',
        description: 'Filter the log sources list by status (all, deployed, ready, warn, draft) or search query.',
        params: {
          filter: { type: 'enum', description: 'Status filter', values: ['all', 'deployed', 'ready', 'warn', 'draft'] },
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
      {/* NAN-3248 (main; NAN-4922 port): normal document flow inside the app
          scroller. A fill-height column gave the table only the height left
          over by the chart, often ~0, and nothing scrolled. */}
      <LogSourcesPageShell active="sources" testId="log-sources-page">
        <PageHeader
          className="shrink-0 border-b border-border bg-card/40 px-5 py-3.5"
          title={<Term id="log-source">Log sources</Term>}
          description="Monitor active log feeds, parser health, event volume, and ingestion delivery status."
          meta={
            !logSourcesError && (exceptionStats.unparsed > 0 || exceptionStats.attention > 0) ? (
              <MetaRow
                items={[
                  exceptionStats.unparsed > 0 ? (
                    <StatusText key="unparsed" tone="warning">
                      <span className="font-mono tabular-nums">{exceptionStats.unparsed}</span> receiving unparsed
                    </StatusText>
                  ) : null,
                  exceptionStats.attention > 0 ? (
                    <StatusText key="attention" tone="warning">
                      <span className="font-mono tabular-nums">{exceptionStats.attention}</span> delivery issue
                      {exceptionStats.attention === 1 ? '' : 's'}
                    </StatusText>
                  ) : null,
                ]}
              />
            ) : undefined
          }
          actions={
            <>
              <Button
                variant="outline"
                size="sm"
                className="h-7 gap-1.5"
                onClick={refetch}
                aria-label="Refresh log sources"
                title="Refresh"
              >
                <RefreshCw className="w-3.5 h-3.5" />
              </Button>
              {canCreate && (
                <>
                  <Button
                    asChild
                    variant="outline"
                    size="sm"
                    className="h-7 gap-1.5 text-[12px]"
                    data-testid="log-sources-quick-connect"
                  >
                    <Link to={`${ADD_DATA_PATH}?mode=quick`}>
                      <Zap className="w-3.5 h-3.5" strokeWidth={1.5} />
                      Quick connect
                    </Link>
                  </Button>
                  <Button size="sm" className="h-7 gap-1.5" onClick={() => navigate(ADD_DATA_PATH)}>
                    <Plus className="w-3.5 h-3.5" />
                    Add source
                  </Button>
                </>
              )}
            </>
          }
        />

        <div className="shrink-0 border-b border-border bg-background px-4 pt-3 pb-3 flex flex-col gap-3">
          <IngestionActivityChart
            history={ingestionHistory ?? []}
            loading={ingestionHistoryLoading && ingestionHistory == null}
            error={ingestionHistoryError}
            onRetry={() => void refetchIngestionHistory()}
          />
        </div>

        <Toolbar
          query={searchQuery}
          onQueryChange={setSearchQuery}
          filter={filter}
          onFilterChange={setFilter}
          stats={stats}
          unknown={!!logSourcesError}
        />

        <div className="overflow-x-auto" data-testid="log-sources-table-region">
          <InProgressSetups />
          <UnassignedSources />
          {loading ? (
            <div className="flex items-center justify-center py-16">
              <LoadingIcon className="w-6 h-6 text-muted-foreground" />
            </div>
          ) : logSourcesError ? (
            <LoadErrorBanner what="log sources" error={logSourcesError} onRetry={refetch} className="m-4" />
          ) : filtered.length === 0 ? (
            <EmptyState
              hasQuery={!!searchQuery || filter !== 'all'}
              canCreate={canCreate}
              onNew={() => navigate(ADD_DATA_PATH)}
              onBrowse={() => navigate('/ingestion/log-sources/repositories')}
            />
          ) : (
            <LogSourceTable
              rows={filtered}
              connectById={connectById}
              attentionBySource={attentionBySource}
              savedSessionBySource={savedSessionBySource}
              restrictedSet={restrictedSet}
              canEdit={canEdit}
              canDeploy={canDeploy}
              canDelete={canDelete}
              onToggle={handleOpenToggle}
              onDeploy={handleOpenDeploy}
              onUndeploy={handleOpenUndeploy}
              onDelete={handleDeleteClick}
            />
          )}
        </div>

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
          confirmTone="warn"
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
          confirmTone={logSourceToAction?.enabled ? 'warn' : 'default'}
          onConfirm={handleToggle}
        />
      </LogSourcesPageShell>
    </TooltipProvider>
  );
}

/** The source's source_type or any claimed route key is in the registry. */
function isRestrictedSource(
  ls: { source_type: string; match_values?: string[] | null },
  restricted: Set<string>,
): boolean {
  if (restricted.size === 0) return false;
  const keys = [ls.source_type, ...(ls.match_values ?? [])];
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
}: {
  query: string;
  onQueryChange: (v: string) => void;
  filter: FilterId;
  onFilterChange: (id: FilterId) => void;
  stats: { total: number; deployed: number; ready: number; warn: number; draft: number };
  unknown?: boolean;
}) {
  const items: Array<{ id: FilterId; label: string; count: number }> = [
    { id: 'all', label: 'All', count: stats.total },
    { id: 'deployed', label: 'Deployed', count: stats.deployed },
    { id: 'ready', label: 'Ready', count: stats.ready },
    { id: 'draft', label: 'Draft', count: stats.draft },
    { id: 'warn', label: 'Pending deploy', count: stats.warn },
  ];
  return (
    <div className="shrink-0 flex flex-wrap items-center gap-2 px-4 py-2 border-b border-border bg-card/40">
      <div className="relative">
        <Search className="w-3.5 h-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
        <Input
          value={query}
          onChange={(e) => onQueryChange(e.target.value)}
          placeholder="Search log sources, vendors, products…"
          aria-label="Search log sources"
          className="h-8 pl-8 w-[340px] max-w-full text-[12px] bg-card"
        />
      </div>
      <div className="flex items-center gap-0.5 bg-card rounded-md p-0.5 border border-border">
        {items.map((it) => {
          const warnHighlight = it.id === 'warn' && !unknown && it.count > 0;
          const active = filter === it.id;
          return (
            <button
              key={it.id}
              type="button"
              onClick={() => onFilterChange(it.id)}
              data-warn={warnHighlight ? 'true' : undefined}
              className={cn(
                'h-[26px] px-2.5 rounded-[4px] text-[11px] font-medium flex items-center gap-1.5 transition-colors',
                warnHighlight
                  ? active
                    ? 'bg-warning/15 text-warning'
                    : 'text-warning hover:bg-warning/10'
                  : active
                    ? 'bg-primary/15 text-primary'
                    : 'text-foreground/80 hover:text-foreground hover:bg-foreground/5',
              )}
            >
              {it.label}
              <span
                className={cn(
                  'font-mono text-[10.5px] tabular-nums',
                  warnHighlight
                    ? 'text-warning'
                    : active
                      ? 'text-primary/80'
                      : 'text-muted-foreground/70',
                )}
              >
                {unknown ? '—' : it.count}
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

// ----- Table -----

function LogSourceTable({
  rows,
  connectById,
  attentionBySource,
  savedSessionBySource,
  restrictedSet,
  canEdit,
  canDeploy,
  canDelete,
  onToggle,
  onDeploy,
  onUndeploy,
  onDelete,
}: {
  rows: LogSource[];
  connectById: Map<string, LogSourceConnectStatus>;
  attentionBySource?: Map<string, DeliveryAttention[]>;
  savedSessionBySource?: Map<string, AddFeedSessionSummary>;
  restrictedSet: Set<string>;
  canEdit: boolean;
  canDeploy: boolean;
  canDelete: boolean;
  onToggle: (ls: LogSource) => void;
  onDeploy: (ls: LogSource) => void;
  onUndeploy: (ls: LogSource) => void;
  onDelete: (ls: LogSource) => void;
}) {
  return (
    <div className="@container/table">
      <table className="w-full table-fixed text-[12px]">
        <thead>
          <tr className="border-b border-border bg-card/40">
            <th className="text-left font-medium text-[11px] text-muted-foreground pl-4 py-2">
              Feed
            </th>
            <th className="text-left font-medium text-[11px] text-muted-foreground py-2 w-[110px] @max-[900px]/table:hidden">
              Type
            </th>
            <th className="text-left font-medium text-[11px] text-muted-foreground py-2 w-[180px] @max-[1100px]/table:hidden">
              Vendor / Product
            </th>
            <th className="text-left font-medium text-[11px] text-muted-foreground py-2 w-[165px] @max-[760px]/table:hidden">
              Ingest 24h
            </th>
            <th className="text-left font-medium text-[11px] text-muted-foreground py-2 w-[150px]">
              <Term id="source-status">Status</Term>
            </th>
            <th className="text-left font-medium text-[11px] text-muted-foreground py-2 w-[120px] @max-[640px]/table:w-[56px]">
              Enabled
            </th>
            <th className="w-[44px] py-2"></th>
          </tr>
        </thead>
        <tbody>
          {rows.map((ls) => (
            <LogSourceRow
              key={ls.id}
              source={ls}
              connect={connectById.get(ls.id)}
              attention={attentionBySource?.get(ls.id)}
              savedSession={savedSessionBySource?.get(ls.id)}
              restricted={isRestrictedSource(ls, restrictedSet)}
              canEdit={canEdit}
              canDeploy={canDeploy}
              canDelete={canDelete}
              onToggle={onToggle}
              onDeploy={onDeploy}
              onUndeploy={onUndeploy}
              onDelete={onDelete}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function LogSourceRow({
  source,
  connect,
  attention,
  savedSession,
  restricted,
  canEdit,
  canDeploy,
  canDelete,
  onToggle,
  onDeploy,
  onUndeploy,
  onDelete,
}: {
  source: LogSource;
  connect?: LogSourceConnectStatus;
  attention?: DeliveryAttention[];
  /** NAN-6112: this user's saved Add Feed progress on the draft. */
  savedSession?: AddFeedSessionSummary;
  restricted: boolean;
  canEdit: boolean;
  canDeploy: boolean;
  canDelete: boolean;
  onToggle: (ls: LogSource) => void;
  onDeploy: (ls: LogSource) => void;
  onUndeploy: (ls: LogSource) => void;
  onDelete: (ls: LogSource) => void;
}) {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const highlighted = params.get('highlight') === source.id;
  const status = deriveStatus(source);
  // NAN-5132: a deploy job this tab started for the row (phase, then outcome).
  const deployJob = useDeployJob(source.id, { fetchOnMount: false });
  const pending = derivePendingDeploy(source);
  const warn = pending; // single warn signal until backend ships richer health data
  const transportLabel = logSourceTransportLabel(source);
  const notParsed = receivingWithoutParser(source, connect);

  const slugLabel = logSourceSlugLabel(source, connect);
  const summaryText = source.description ? descriptionSummary(source.description) : '';

  return (
    <tr
      data-highlighted={highlighted || undefined}
      className={cn('border-b border-border cursor-pointer group hover:bg-foreground/[0.03]', highlighted && 'bg-accent outline outline-1 outline-primary -outline-offset-1')}
      onClick={() => navigate(`/ingestion/log-sources/${source.id}`)}
    >
      {/* Feed — compact 2-line row (no repeated decorative icon box) */}
      <td className="pl-4 pr-3 py-2 align-top">
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-[12.5px] font-medium text-foreground truncate group-hover:text-primary transition-colors">
              {source.name}
            </span>
            {attention && attention.length > 0 && <DeliveryAttentionBadge items={attention} />}
            {warn && (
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
                  Edits since the last deploy haven't been applied to the ingest pipeline yet.
                </TooltipContent>
              </Tooltip>
            )}
            {restricted && (
              <Tooltip>
                <TooltipTrigger asChild>
                  <button
                    type="button"
                    onClick={(e) => e.stopPropagation()}
                    className="shrink-0 inline-flex items-center gap-1 rounded-sm border border-warning/30 bg-warning/10 px-1.5 py-px text-[10.5px] font-medium text-warning"
                  >
                    <EyeOff className="w-[10px] h-[10px]" />
                    Restricted
                  </button>
                </TooltipTrigger>
                <TooltipContent side="top" sideOffset={6} collisionPadding={8} className="text-[11px] max-w-[280px]">
                  Only admins and groups granted this source type can see its events.
                  Manage in Settings → Source Visibility.
                </TooltipContent>
              </Tooltip>
            )}
            {/* Inline transport when Type col hidden */}
            <span className="hidden @max-[900px]/table:inline font-mono text-[10.5px] text-muted-foreground">
              {transportLabel}
            </span>
          </div>
          <div className="mt-0.5 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] text-muted-foreground min-w-0">
            <span className="shrink-0 font-mono text-[10.5px]" data-testid="log-source-slugs">
              {slugLabel}
            </span>
            {source.source_type && source.source_type !== slugLabel && (
              <span className="shrink-0 font-mono text-[10.5px] text-muted-foreground/80">
                {source.source_type}
              </span>
            )}
            {source.namespace && source.namespace !== 'default' && (
              <span className="shrink-0 font-mono text-[10.5px] text-muted-foreground/80">
                {source.namespace}
              </span>
            )}
            {(source.vendor || source.product) && (
              <span className="hidden @max-[1100px]/table:inline-flex shrink-0 items-center gap-1.5 text-[11px]">
                {source.vendor && <span>{source.vendor}</span>}
                {source.product && <span className="text-muted-foreground/75">{source.product}</span>}
              </span>
            )}
          </div>
          {summaryText && (
            <p
              className="mt-1 line-clamp-2 break-words text-[11px] leading-snug text-muted-foreground/80"
              title={source.description || summaryText}
            >
              {summaryText}
            </p>
          )}
        </div>
      </td>

      {/* Type */}
      <td className="py-2 align-top @max-[900px]/table:hidden">
        <span className="font-mono text-[11px] text-muted-foreground">{transportLabel}</span>
      </td>

      {/* Vendor / Product */}
      <td className="py-2 pr-3 align-top @max-[1100px]/table:hidden">
        {source.vendor || source.product ? (
          <div className="min-w-0">
            <div className="truncate text-[11.5px] text-foreground">{source.vendor || '-'}</div>
            {source.product && <div className="truncate text-[10.5px] text-muted-foreground">{source.product}</div>}
          </div>
        ) : (
          <div className="text-[11px] text-muted-foreground/70">-</div>
        )}
      </td>

      {/* Ingest 24h (from the per-source connect status) */}
      <td className="py-2 align-top @max-[760px]/table:hidden">
        <IngestSummaryCell connect={connect ?? null} />
      </td>

      {/* Status */}
      <td className="py-2 align-top">
        <StatusBadge
          notParsed={notParsed}
          status={status}
          validated={source.validated}
          validationError={source.validation_error}
          stale={connect?.state === 'no_recent_data'}
        />
        {deployJob && (
          <span
            data-testid="row-deploy-job"
            className="block mt-0.5 text-[10.5px] font-mono text-muted-foreground truncate"
            title={deployJob.message ?? undefined}
          >
            {isTerminal(deployJob) ? stateLabel(deployJob) : phaseLabel(deployJob.phase)}
          </span>
        )}
        {connect && <ConnectLine connect={connect} />}
        {status === 'draft' && (
          <Link
            to={
              savedSession
                ? resumeHref(savedSession)
                : `/ingestion/log-sources/new?source_id=${encodeURIComponent(source.id)}&stage_hint=${connect && connect.events_24h > 0 ? 'parse' : 'connect'}`
            }
            onClick={(e) => e.stopPropagation()}
            className="block mt-0.5 text-[11px] text-primary hover:underline"
            data-testid="continue-setup"
          >
            Finish setup →
          </Link>
        )}
      </td>

      {/* Enabled */}
      <td className="py-2 align-top">
        <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
          <EnabledToggle
            checked={source.enabled}
            disabled={!canEdit}
            warn={warn}
            onClick={() => onToggle(source)}
          />
          <span
            className={cn(
              'text-[11px] font-medium @max-[640px]/table:hidden',
              source.enabled
                ? warn
                  ? 'text-warning'
                  : 'text-foreground/80'
                : 'text-muted-foreground',
            )}
          >
            {source.enabled ? 'Enabled' : 'Disabled'}
          </span>
        </div>
      </td>

      {/* Overflow */}
      <td className="pr-3 py-2 align-top">
        <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
          {canEdit && notParsed && status !== 'draft' && (
            <Button variant="outline" size="sm" className="h-7 text-[11px]" asChild>
              <Link to={`${ADD_DATA_PATH}?source_id=${encodeURIComponent(source.id)}&stage=parse`}>Build parser</Link>
            </Button>
          )}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                aria-label={`Actions for ${source.name}`}
                className="w-7 h-7 rounded-md flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-foreground/5 transition-colors"
              >
                <MoreHorizontal className="w-4 h-4" />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="bg-card border-border">
              <Link to={`/ingestion/log-sources/${source.id}`}>
                <DropdownMenuItem className="cursor-pointer text-[11.5px]">
                  <Eye className="w-3.5 h-3.5 mr-2" />
                  View details
                </DropdownMenuItem>
              </Link>
              {canEdit && (
                <Link to={`/ingestion/log-sources/${source.id}`}>
                  <DropdownMenuItem className="cursor-pointer text-[11.5px]">
                    <Pencil className="w-3.5 h-3.5 mr-2" />
                    Edit
                  </DropdownMenuItem>
                </Link>
              )}
              {canDeploy && (
                <>
                  <DropdownMenuSeparator />
                  {source.deployed ? (
                    <DropdownMenuItem
                      className="cursor-pointer text-[11.5px] text-warning focus:text-warning focus:bg-warning/10"
                      onClick={() => onUndeploy(source)}
                    >
                      <Power className="w-3.5 h-3.5 mr-2" />
                      Undeploy
                    </DropdownMenuItem>
                  ) : (
                    <DropdownMenuItem
                      className="cursor-pointer text-[11.5px]"
                      disabled={!source.validated}
                      onClick={() => onDeploy(source)}
                    >
                      <Rocket className="w-3.5 h-3.5 mr-2" />
                      Deploy
                    </DropdownMenuItem>
                  )}
                </>
              )}
              {canDelete && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    className="cursor-pointer text-[11.5px] text-destructive focus:text-destructive focus:bg-destructive/10"
                    onClick={() => onDelete(source)}
                  >
                    <Trash2 className="w-3.5 h-3.5 mr-2" />
                    Delete
                  </DropdownMenuItem>
                </>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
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

/** Main's "Ingest 24h" column, from the connect status (rollup counts, any token). */
function IngestSummaryCell({ connect }: { connect: LogSourceConnectStatus | null }) {
  if (!connect) {
    return <div className="text-[11px] text-muted-foreground/70">—</div>;
  }
  return (
    <div className="min-w-0" data-testid="ingest-summary">
      <div className="flex items-center gap-1.5">
        <span className={cn('w-1.5 h-1.5 rounded-full shrink-0', INGEST_HEALTH_DOT[connect.state] ?? 'bg-muted-foreground/40')} />
        <span className="text-[11.5px] font-mono text-foreground tabular-nums">{formatCompactNumber(connect.events_24h)}</span>
        <span className="text-[10.5px] text-muted-foreground">ev</span>
      </div>
      <div className="text-[10.5px] text-muted-foreground">
        {connect.last_seen ? (
          <>
            Last <span className="font-mono tabular-nums">{formatRelativeCompact(connect.last_seen)}</span>
          </>
        ) : (
          'Waiting for first event'
        )}
      </div>
    </div>
  );
}

/** NAN-4912: the source's connect state under its status. */
function ConnectLine({ connect }: { connect: LogSourceConnectStatus }) {
  const tone =
    connect.state === 'receiving_unparsed' || connect.state === 'no_recent_data'
      ? 'text-warning'
      : connect.state === 'receiving'
        ? 'text-foreground/80'
        : 'text-muted-foreground';
  const count =
    connect.events_24h >= 1000 ? `${(connect.events_24h / 1000).toFixed(1)}k` : String(connect.events_24h);
  return (
    <div className={cn('mt-0.5 flex items-center gap-2 text-[10.5px]', tone)} data-testid="connect-line" data-state={connect.state}>
      <span>{CONNECT_STATE_LABEL[connect.state]}</span>
      {connect.events_24h > 0 && <span className="font-mono tabular-nums text-muted-foreground">{count}/24h</span>}
    </div>
  );
}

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
      <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-sm border border-warning/30 bg-warning/10 px-1.5 py-0.5 text-[10.5px] font-medium text-warning">
        Receiving (<Term id="raw-passthrough">not parsed</Term>)
      </span>
    );
  }
  // NAN-1920: a wizard draft (onboarded, not yet deployed) is its own first-
  // class state and wins over every other badge — a draft is typically also
  // unvalidated, but we surface the more meaningful "in progress" signal.
  if (status === 'draft') {
    return (
      <span className="inline-flex items-center gap-1 rounded-sm border border-dashed border-border px-1.5 py-0.5 text-[10.5px] font-medium text-muted-foreground">
        <Pencil className="w-3 h-3" />
        Draft
      </span>
    );
  }
  // Non-draft feed whose VRL hasn't passed validation. Relabeled from "Draft"
  // (NAN-1920) so it no longer collides with the lifecycle Draft badge above.
  if (!validated) {
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <button
            type="button"
            onClick={(e) => e.stopPropagation()}
            className="inline-flex items-center gap-1 rounded-sm border border-warning/30 bg-warning/10 px-1.5 py-0.5 text-[10.5px] font-medium text-warning"
          >
            <AlertTriangle className="w-3 h-3" />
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
      return (
        <span className="inline-flex items-center gap-1 rounded-sm border border-warning/30 bg-warning/10 px-1.5 py-0.5 text-[10.5px] font-medium text-warning">
          Stale
        </span>
      );
    }
    return <span className="text-[11px] text-muted-foreground">Deployed</span>;
  }
  if (status === 'paused') {
    return (
      <span className="inline-flex items-center rounded-sm border border-border px-1.5 py-0.5 text-[10.5px] font-medium text-muted-foreground">
        Paused
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded-sm border border-border px-1.5 py-0.5 text-[10.5px] font-medium text-foreground/80">
      Ready
    </span>
  );
}

function EnabledToggle({
  checked,
  warn,
  disabled,
  onClick,
}: {
  checked: boolean;
  warn?: boolean;
  disabled?: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      aria-pressed={checked}
      className={cn(
        'w-[30px] h-[17px] rounded-full flex items-center transition-colors relative shrink-0',
        checked ? (warn ? 'bg-warning' : 'bg-primary') : 'bg-foreground/[0.05] border border-border',
        disabled && 'opacity-50 cursor-not-allowed',
      )}
    >
      <span
        className={cn(
          'absolute w-[13px] h-[13px] rounded-full bg-white shadow transition-all',
          checked ? 'left-[15px]' : 'left-[2px]',
        )}
      />
    </button>
  );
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
      <div className="flex flex-col items-center justify-center py-16 px-4 text-center">
        <Rss className="w-10 h-10 text-muted-foreground/50 mb-3" />
        <div className="text-[12.5px] font-medium text-foreground">No matching log sources</div>
        <div className="text-[11px] text-muted-foreground mt-1">Try a different search or filter.</div>
      </div>
    );
  }
  return (
    <div className="flex flex-col items-center justify-center py-20 px-4 text-center">
      <Rss className="w-10 h-10 text-muted-foreground/50 mb-3" />
      <div className="text-[13px] font-medium text-foreground">No log sources yet</div>
      <div className="flex items-center gap-2 mt-4">
        <Button variant="outline" size="sm" className="h-8" onClick={onBrowse}>
          Browse repositories
        </Button>
        {canCreate && (
          <Button size="sm" className="h-8 gap-1.5" onClick={onNew}>
            <Plus className="w-3.5 h-3.5" />
            Add source
          </Button>
        )}
      </div>
    </div>
  );
}

// ----- Confirmation dialogs -----

function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel,
  confirmTone = 'default',
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  confirmLabel: string;
  confirmTone?: 'default' | 'warn' | 'danger';
  onConfirm: () => void;
}) {
  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent className="max-w-md gap-0 p-0 bg-card border-border text-foreground">
        <AlertDialogHeader className="border-b border-border px-5 py-4">
          <AlertDialogTitle className="text-[14px] font-semibold">{title}</AlertDialogTitle>
          <AlertDialogDescription className="text-[12px] text-muted-foreground">
            {description}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter className="border-t border-border px-5 py-3">
          <AlertDialogCancel className="h-8 text-[11.5px]">Cancel</AlertDialogCancel>
          <AlertDialogAction
            className={cn(
              'h-8 text-[11.5px]',
              confirmTone === 'warn' && 'bg-warning hover:bg-warning/90 text-warning-foreground',
              confirmTone === 'danger' && 'bg-destructive hover:bg-destructive/90 text-destructive-foreground',
            )}
            onClick={onConfirm}
          >
            {confirmLabel}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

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
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent className="max-w-lg gap-0 p-0 bg-card border-border text-foreground">
        <AlertDialogHeader className="border-b border-border px-5 py-4">
          <AlertDialogTitle className="text-[14px] font-semibold">Delete log source</AlertDialogTitle>
          <AlertDialogDescription asChild>
            <div className="text-[12px] text-muted-foreground">
              Delete "{logSource?.name}"? This action cannot be undone.
            </div>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <div className="px-5 py-4 space-y-3">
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
            <div className="rounded-md border border-primary/30 bg-primary/[0.06] p-3">
              <div className="flex items-start gap-2">
                <Network className="h-4 w-4 text-primary mt-0.5 shrink-0" />
                <div className="min-w-0">
                  <div className="text-[11.5px] font-medium text-primary">
                    {associatedRules.length} routing rule{associatedRules.length > 1 ? 's' : ''} route to this log source
                  </div>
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
                </div>
              </div>
            </div>
          ) : null}
        </div>
        <AlertDialogFooter className="border-t border-border px-5 py-3">
          <AlertDialogCancel className="h-8 text-[11.5px]">Cancel</AlertDialogCancel>
          <AlertDialogAction
            disabled={checking}
            onClick={onConfirm}
            className="h-8 text-[11.5px] bg-destructive hover:bg-destructive/90 text-destructive-foreground"
          >
            Delete
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

export default LogSources;
