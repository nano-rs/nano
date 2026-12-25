// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Log Sources → Cloud pull (route /ingestion/log-sources/cloud-pull).
 *
 * Dedicated, human-first home for Cloud Pull sources (AWS S3 + SQS, AWS SQS,
 * CrowdStrike FDR, GCP Pub/Sub, Azure Event Hubs, Kafka).
 *
 * - Empty state offers clickable provider cards straight into setup.
 * - Active table shows target (queue/subscription/hub/topic), credential,
 *   plain-English Pulling/Paused/Error status, and inline Test / Pause / Edit.
 * - Clicking any source opens the unified `CloudPullSetup` drawer pre-filled
 *   for editing and live non-destructive sample peeking, with legacy multi-rule
 *   routing tucked behind an optional "Advanced routing" link.
 * - Saved credentials live centrally on the Credentials tab.
 */

import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertCircle,
  ArrowUpRight,
  Cloud,
  CloudDownload,
  Database,
  KeyRound,
  MoreHorizontal,
  Pause,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react';

import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { LogSourcesPageHeader, LogSourcesPageShell } from '@/components/add-data/LogSourcesPageShell';
import {
  CloudPullSetup,
  PULL_PROVIDERS,
  pullProviderMeta,
  summarizePullTarget,
  type PullProviderId,
} from '@/components/cloud-pull/CloudPullSetup';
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
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { Term } from '@/components/ui/term';
import { useAuth } from '@/contexts/AuthContext';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import type { SourceConfiguration, TestPullSourceResponse } from '@/lib/api';
import { PULL_CONFIG_TYPES } from '@/lib/cloud-pull';
import { INGEST_CREDENTIALS_PATH, sourceConfigPath } from '@/lib/ingestion-paths';
import { cn } from '@/lib/utils';

type StatusFilter = 'all' | 'pulling' | 'paused' | 'error';
type PullStatus = 'pulling' | 'paused' | 'error';

const FAILED_DEPLOY_STATUSES = new Set([
  'quarantined',
  'quarantine_unconfirmed',
  'failure',
  'unconfirmed',
]);

const OOTB_SEED_ID_PREFIX = 'srcfg_1g00000000000000000000000';
const OOTB_SEED_UUID_PREFIX = '30000000-0000-0000-0000-00000000000';

function hasConfiguredPullTarget(config: SourceConfiguration): boolean {
  const c = (config.connection_config ?? {}) as Record<string, unknown>;
  switch (config.config_type) {
    case 'aws_s3':
      return Boolean(String(c.sqs_queue_url || '').trim());
    case 'aws_sqs':
    case 'crowdstrike_fdr':
      return Boolean(String(c.queue_url || c.sqs_queue_url || '').trim());
    case 'gcp_pubsub':
      return Boolean(String(c.project || '').trim() || String(c.subscription || '').trim());
    case 'azure_event_hubs':
      return Boolean(String(c.event_hub_name || '').trim() || String(c.namespace || '').trim());
    case 'kafka':
      return Boolean(
        String(c.bootstrap_servers || '').trim() ||
          (Array.isArray(c.topics) && c.topics.some((t) => String(t).trim())),
      );
    default:
      return true;
  }
}

/** Hide empty unconfigured OOTB DB seed placeholders (Kafka/S3/PubSub shells with no target). */
function isUnconfiguredSeedShell(config: SourceConfiguration): boolean {
  const isSeedId =
    config.id.startsWith(OOTB_SEED_ID_PREFIX) ||
    config.id.startsWith(OOTB_SEED_UUID_PREFIX);
  return (
    isSeedId &&
    !config.enabled &&
    !config.deployed &&
    !config.credential_id &&
    !hasConfiguredPullTarget(config)
  );
}

function deployFailure(config: SourceConfiguration): string | null {
  const last = config.last_deployment;
  if (!last || last.action !== 'deploy' || !FAILED_DEPLOY_STATUSES.has(last.status)) {
    return null;
  }
  return last.error_message || last.status;
}

function pullStatusOf(config: SourceConfiguration): PullStatus {
  if (deployFailure(config)) return 'error';
  if (config.enabled && config.deployed) return 'pulling';
  return 'paused';
}

function fmtCount(n: number | null | undefined): string {
  if (!n || !Number.isFinite(n) || n <= 0) return '0';
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(2).replace(/\.?0+$/, '')}B`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1).replace(/\.0$/, '')}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1).replace(/\.0$/, '')}k`;
  return Math.round(n).toString();
}

function ambientAuthLabel(configType: string): string {
  switch (configType) {
    case 'aws_s3':
    case 'aws_sqs':
    case 'crowdstrike_fdr':
      return 'Host IAM role';
    case 'gcp_pubsub':
      return 'Host GCE/GKE identity';
    case 'azure_event_hubs':
      return 'Managed identity';
    case 'kafka':
      return 'No auth';
    default:
      return 'Ambient';
  }
}

function StatusPill({ status }: { status: PullStatus }) {
  const [label, cls] =
    status === 'pulling'
      ? ['pulling', 'text-emerald-600 dark:text-emerald-400 border-emerald-600/40 bg-emerald-500/[0.06]']
      : status === 'error'
        ? ['error', 'text-red-600 dark:text-red-400 border-red-600/40 bg-red-500/[0.06]']
        : ['paused', 'text-muted-foreground border-border'];
  return (
    <span
      className={cn(
        'inline-flex items-center rounded border px-1.5 py-px font-mono text-[10.5px] uppercase tracking-wider',
        cls,
      )}
    >
      {label}
    </span>
  );
}

type SheetState =
  | { mode: 'closed' }
  | { mode: 'create'; provider: PullProviderId }
  | {
      mode: 'edit';
      config: SourceConfiguration;
      initialTestResult?: TestPullSourceResponse | null;
      nonce: number;
    };

export function CloudPull() {
  useDocumentTitle('Cloud pull');
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const { hasPermission } = useAuth();

  const canSources = hasPermission('source_configs:view');
  const canCreate = hasPermission('source_configs:create');
  const canEdit = hasPermission('source_configs:edit');
  const canDeploy = hasPermission('source_configs:deploy');
  const canDelete = hasPermission('source_configs:delete');
  const canCredentials = hasPermission('credentials:view');
  const canUseCredentials = hasPermission('credentials:use');

  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [sheet, setSheet] = useState<SheetState>({ mode: 'closed' });
  const [deleteTarget, setDeleteTarget] = useState<SourceConfiguration | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);

  const configsQuery = useQuery({
    queryKey: ['sourceConfigs'],
    queryFn: () => api.listSourceConfigs(),
    enabled: canSources,
  });

  const credsQuery = useQuery({
    queryKey: ['credentials'],
    queryFn: () => api.listCredentials().then((r) => r.credentials),
    enabled: canSources && canCredentials,
    staleTime: 30_000,
  });

  const credentialById = useMemo(
    () => new Map((credsQuery.data ?? []).map((c) => [c.id, c])),
    [credsQuery.data],
  );

  const pullConfigs = useMemo(
    () =>
      (configsQuery.data ?? []).filter(
        (c) =>
          (PULL_CONFIG_TYPES as readonly string[]).includes(c.config_type) &&
          !isUnconfiguredSeedShell(c),
      ),
    [configsQuery.data],
  );

  const counts = useMemo(() => {
    let pulling = 0;
    let paused = 0;
    let error = 0;
    for (const c of pullConfigs) {
      const s = pullStatusOf(c);
      if (s === 'pulling') pulling += 1;
      else if (s === 'error') error += 1;
      else paused += 1;
    }
    return { total: pullConfigs.length, pulling, paused, error };
  }, [pullConfigs]);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return pullConfigs.filter((c) => {
      const st = pullStatusOf(c);
      if (statusFilter !== 'all' && st !== statusFilter) return false;
      if (!q) return true;
      const meta = pullProviderMeta(c.config_type);
      const credName = c.credential_id ? credentialById.get(c.credential_id)?.name ?? '' : '';
      const hay = [
        c.name,
        c.description ?? '',
        c.config_type,
        meta?.label ?? '',
        summarizePullTarget(c),
        credName,
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [pullConfigs, searchQuery, statusFilter, credentialById]);

  const pivtActions = useMemo(
    () => [
      definePivtAction<{ status?: StatusFilter; search?: string }>({
        name: 'cloud_pull.filter',
        description: 'Filter cloud pull sources by status (all, pulling, paused, error) or search text.',
        params: {
          status: { type: 'enum', description: 'Pull status filter', values: ['all', 'pulling', 'paused', 'error'] },
          search: { type: 'string', description: 'Search text (empty clears)', maxLength: 200 },
        },
        permission: 'source_configs:view',
        mutates: false,
        run: async (p) => {
          if (p.status !== undefined) setStatusFilter(p.status);
          if (p.search !== undefined) setSearchQuery(p.search);
          return { summary: 'Filtered cloud pull sources' };
        },
      }),
    ],
    [],
  );

  // Never include credential values or raw connection secrets.
  usePivtPage({
    icon: 'Package',
    getContext: () => ({
      pageKey: 'cloud-pull',
      title: 'Cloud Pull Sources',
      facts: [
        { label: 'showing', value: `${filtered.length} of ${counts.total}` },
        { label: 'status', value: `${counts.pulling} pulling · ${counts.paused} paused · ${counts.error} error` },
        ...(statusFilter !== 'all' || searchQuery ? [{ label: 'filter', value: `${statusFilter}${searchQuery ? ` · "${searchQuery}"` : ''}` }] : []),
      ],
      data: {
        counts,
        filters: { status: statusFilter, search: searchQuery || null },
        pull_sources: filtered.slice(0, 15).map((c) => ({
          id: c.id,
          name: c.name,
          config_type: c.config_type,
          status: pullStatusOf(c),
          target: summarizePullTarget(c),
          deploy_error: deployFailure(c),
        })),
      },
    }),
    actions: pivtActions,
    suggestions: [
      'Which cloud pull sources have deployment or connection errors?',
      'How do I troubleshoot AWS S3/SQS or GCP Pub/Sub ingestion?',
    ],
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.deleteSourceConfig(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['sourceConfigs'] });
      toast({ title: 'Pull source deleted' });
      setDeleteTarget(null);
    },
    onError: (err) => {
      toast({
        title: 'Could not delete pull source',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    },
  });

  // One-click human Pause / Start: coordinates enabled + deployed cleanly so
  // users never deal with separate "Enable" vs "Deploy" state machines.
  const handleTogglePull = async (config: SourceConfiguration) => {
    const isPulling = pullStatusOf(config) === 'pulling';
    if (isPulling && config.deployed && !canDeploy) {
      toast({
        title: 'Cannot pause pull source',
        description: 'Requires source_configs:deploy to undeploy an active pull source.',
        variant: 'destructive',
      });
      return;
    }
    if (!isPulling && canDeploy && config.credential_id && !canUseCredentials) {
      toast({
        title: 'Cannot start pull source',
        description: 'Requires credentials:use to deploy a pull source with a saved credential.',
        variant: 'destructive',
      });
      return;
    }
    setTogglingId(config.id);
    let didUndeploy = false;
    let didEnable = false;
    try {
      if (isPulling) {
        if (config.deployed) {
          const undep = await api.undeploySourceConfig(config.id);
          if (undep && undep.success === false) {
            toast({
              title: 'Could not pause pull source',
              description: undep.message || 'Undeploy failed; source is still active.',
              variant: 'destructive',
            });
            return;
          }
          didUndeploy = true;
        }
        if (config.enabled) {
          await api.toggleSourceConfig(config.id, false);
        }
        toast({ title: 'Pull source paused', description: config.name });
      } else {
        if (!config.enabled) {
          await api.toggleSourceConfig(config.id, true);
          didEnable = true;
        }
        if (canDeploy) {
          const dep = await api.deploySourceConfig(config.id);
          if (dep && dep.success === false) {
            let rollbackNote = '';
            if (didEnable) {
              try {
                await api.toggleSourceConfig(config.id, false);
                rollbackNote = ' Source rolled back to paused.';
              } catch {
                rollbackNote = ' Warning: source remains enabled but is not deployed.';
              }
            }
            toast({
              title: 'Could not start pulling',
              description: `${dep.message || 'Deployment failed.'}${rollbackNote}`,
              variant: 'destructive',
            });
          } else {
            toast({ title: 'Pull source started', description: config.name });
          }
        } else {
          toast({ title: 'Pull source enabled', description: config.name });
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (isPulling && didUndeploy) {
        toast({
          title: 'Pull source partially paused',
          description: `Undeployed from ingest, but failed to mark disabled: ${msg}`,
          variant: 'destructive',
        });
      } else if (!isPulling && didEnable) {
        let rollbackNote = '';
        try {
          await api.toggleSourceConfig(config.id, false);
          rollbackNote = ' Source rolled back to paused.';
        } catch {
          rollbackNote = ' Warning: source remains enabled but is not deployed.';
        }
        toast({
          title: 'Could not start pull source',
          description: `${msg}${rollbackNote}`,
          variant: 'destructive',
        });
      } else {
        toast({
          title: isPulling ? 'Could not pause pull source' : 'Could not start pull source',
          description: msg,
          variant: 'destructive',
        });
      }
    } finally {
      void queryClient.invalidateQueries({ queryKey: ['sourceConfigs'] });
      setTogglingId(null);
    }
  };

  // Non-destructive inline Test right from any row — opens the source drawer
  // with live sample preview and latency already loaded.
  const handleQuickTest = async (config: SourceConfiguration) => {
    setTestingId(config.id);
    try {
      const result = await api.testPullSource({
        source_config_id: config.id,
        max_samples: 8,
      });
      setSheet({
        mode: 'edit',
        config,
        initialTestResult: result,
        nonce: Date.now(),
      });
    } catch (err) {
      toast({
        title: 'Connection test failed',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    } finally {
      setTestingId(null);
    }
  };

  const openCreate = (provider: PullProviderId = 'aws_s3') => {
    setSheet({ mode: 'create', provider });
  };

  const openEdit = (config: SourceConfiguration) => {
    setSheet({ mode: 'edit', config, initialTestResult: null, nonce: Date.now() });
  };

  const filterTabs: Array<{ id: StatusFilter; label: string; count: number }> = [
    { id: 'all', label: 'All', count: counts.total },
    { id: 'pulling', label: 'Pulling', count: counts.pulling },
    { id: 'paused', label: 'Paused', count: counts.paused },
    ...(counts.error > 0 ? [{ id: 'error' as const, label: 'Error', count: counts.error }] : []),
  ];

  return (
    <LogSourcesPageShell active="cloud-pull" testId="cloud-pull-page">
      <LogSourcesPageHeader
        icon={CloudDownload}
        title={<Term id="cloud-pull">Cloud pull</Term>}
        description="Pull logs directly from cloud queues, storage buckets, event hubs, and Kafka topics."
        meta={
          canSources ? (
            <>
              <span>{counts.pulling} pulling</span>
              <span>{counts.paused} paused</span>
              {counts.error > 0 && (
                <span className="text-red-600 dark:text-red-400">{counts.error} error</span>
              )}
              <InfoTip label="About cloud pull" side="bottom" contentClassName="max-w-[300px]">
                Pull logs directly from AWS S3/SQS, GCP Pub/Sub, Azure Event Hubs, Kafka, or
                CrowdStrike FDR. Paste your queue/topic and credentials inline, peek live samples
                non-destructively, and start pulling in one step.
              </InfoTip>
            </>
          ) : undefined
        }
        actions={
          <>
            {canSources && (
              <Button
                variant="outline"
                size="sm"
                className="h-7 gap-1.5 text-[11.5px]"
                onClick={() => void configsQuery.refetch()}
              >
                <RefreshCw className="w-3 h-3" strokeWidth={1.5} />
                Refresh
              </Button>
            )}
            {canCreate && (
              <Button
                size="sm"
                className="h-7 gap-1.5 text-[11.5px]"
                onClick={() => openCreate('aws_s3')}
                data-testid="cloud-pull-header-add"
              >
                <Plus className="w-3 h-3" strokeWidth={1.5} />
                Add pull source
              </Button>
            )}
          </>
        }
      />

      <div className="px-5 py-4 space-y-4" data-testid="cloud-pull-region">
        {!canSources ? (
          <div className="text-[12px] text-muted-foreground">
            You need <code className="font-mono">source_configs:view</code> to manage cloud pull
            sources.
            {canCredentials && (
              <>
                {' '}
                Manage saved keys on the{' '}
                <Link
                  to={`${INGEST_CREDENTIALS_PATH}?tab=secrets`}
                  className="text-primary hover:underline"
                >
                  Credentials
                </Link>{' '}
                tab.
              </>
            )}
          </div>
        ) : configsQuery.isLoading ? (
          <div className="rounded-md border border-border bg-card flex items-center justify-center py-12">
            <LoadingIcon className="w-5 h-5 text-muted-foreground" />
          </div>
        ) : configsQuery.isError ? (
          <div
            role="alert"
            className="rounded-md border border-destructive/40 bg-destructive/[0.06] px-4 py-3 text-[12px] text-destructive"
          >
            {configsQuery.error instanceof Error
              ? configsQuery.error.message
              : 'Failed to load cloud pull sources.'}
          </div>
        ) : pullConfigs.length === 0 ? (
          <section
            className="rounded-md border border-border bg-card p-5 space-y-4"
            data-testid="cloud-pull-sources"
            aria-label="Cloud pull sources"
          >
            <div className="space-y-1">
              <div className="text-[13px] font-semibold text-foreground">
                Pick a cloud queue or broker to start pulling
              </div>
              <p className="text-[11.5px] text-muted-foreground max-w-[640px] leading-relaxed">
                Paste your queue, subscription, Event Hub, or Kafka topic along with credentials,
                verify live samples with a non-destructive peek, and start ingesting right away.
              </p>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {PULL_PROVIDERS.map((p) => {
                const Icon = p.icon === 'database' ? Database : Cloud;
                return (
                  <button
                    key={p.id}
                    type="button"
                    disabled={!canCreate}
                    onClick={() => openCreate(p.id)}
                    data-testid={`empty-provider-${p.id}`}
                    className="flex items-start gap-2.5 rounded-md border border-border bg-background/60 px-3.5 py-3 text-left transition-colors hover:border-primary/60 hover:bg-primary/[0.04] disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    <Icon className="w-4 h-4 mt-0.5 text-primary shrink-0" strokeWidth={1.5} />
                    <div className="min-w-0">
                      <div className="text-[12.5px] font-medium text-foreground">{p.label}</div>
                      <div className="text-[11px] text-muted-foreground mt-0.5 leading-snug">
                        {p.description}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>
        ) : (
          <section
            className="rounded-md border border-border bg-card"
            data-testid="cloud-pull-sources"
            aria-label="Cloud pull sources"
          >
            <div className="flex items-center gap-2 px-3 py-2 border-b border-border flex-wrap">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
                <Input
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search pull sources…"
                  aria-label="Search pull sources"
                  className="h-7 pl-8 w-[240px] text-[12px] bg-background"
                />
              </div>
              <div className="flex items-center gap-0.5 bg-background rounded-md p-0.5 border border-border">
                {filterTabs.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setStatusFilter(t.id)}
                    className={cn(
                      'h-[24px] px-2.5 rounded-[4px] text-[11px] font-medium flex items-center gap-1.5 transition-colors',
                      statusFilter === t.id
                        ? 'bg-primary/15 text-primary'
                        : 'text-foreground/80 hover:text-foreground hover:bg-foreground/5',
                    )}
                  >
                    {t.label}
                    <span
                      className={cn(
                        'font-mono text-[10px] tabular-nums',
                        statusFilter === t.id ? 'text-primary/80' : 'text-muted-foreground/70',
                      )}
                    >
                      {t.count}
                    </span>
                  </button>
                ))}
              </div>
            </div>

            {filtered.length === 0 ? (
              <div className="p-6 text-center text-[12px] text-muted-foreground">
                No pull sources match your filter.{' '}
                <button
                  type="button"
                  onClick={() => {
                    setSearchQuery('');
                    setStatusFilter('all');
                  }}
                  className="text-primary hover:underline"
                >
                  Clear filter
                </button>
              </div>
            ) : (
              <div
                tabIndex={0}
                role="region"
                aria-label="Cloud pull sources table"
                className="overflow-x-auto @container/table focus:outline-none focus-visible:ring-1 focus-visible:ring-primary"
              >
                <table className="w-full text-[12px]">
                  <thead className="sticky top-0 bg-card">
                    <tr className="border-b border-border text-left">
                      <th
                        scope="col"
                        className="px-3 py-1.5 font-normal text-[10.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground"
                      >
                        Source
                      </th>
                      <th
                        scope="col"
                        className="px-3 py-1.5 font-normal text-[10.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground w-[140px] @max-[780px]/table:hidden"
                      >
                        Provider
                      </th>
                      <th
                        scope="col"
                        className="px-3 py-1.5 font-normal text-[10.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground w-[190px] @max-[980px]/table:hidden"
                      >
                        Credential
                      </th>
                      <th
                        scope="col"
                        className="px-3 py-1.5 font-normal text-[10.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground w-[96px]"
                      >
                        Status
                      </th>
                      <th
                        scope="col"
                        className="px-3 py-1.5 font-normal text-[10.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground w-[110px] @max-[1120px]/table:hidden"
                      >
                        24h volume
                      </th>
                      <th scope="col" className="px-3 py-1.5 w-[180px]" aria-label="Actions" />
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((config) => {
                      const meta = pullProviderMeta(config.config_type);
                      const Icon = meta?.icon === 'database' ? Database : Cloud;
                      const status = pullStatusOf(config);
                      const failure = deployFailure(config);
                      const cred = config.credential_id
                        ? credentialById.get(config.credential_id)
                        : undefined;
                      const isTesting = testingId === config.id;
                      const isToggling = togglingId === config.id;

                      return (
                        <tr
                          key={config.id}
                          onClick={() => openEdit(config)}
                          data-testid={`pull-source-row-${config.id}`}
                          className="border-b border-border last:border-b-0 align-middle cursor-pointer hover:bg-muted/30 transition-colors"
                        >
                          <td className="px-3 py-2">
                            <div className="flex items-start gap-2 min-w-0">
                              <Icon
                                className="w-3.5 h-3.5 mt-0.5 text-muted-foreground shrink-0"
                                strokeWidth={1.5}
                              />
                              <div className="min-w-0">
                                <div className="font-medium text-foreground truncate">
                                  {config.name}
                                </div>
                                <div
                                  className="font-mono text-[10.5px] text-muted-foreground truncate max-w-[420px]"
                                  title={summarizePullTarget(config)}
                                >
                                  {summarizePullTarget(config)}
                                </div>
                                {failure && (
                                  <div
                                    className="flex items-center gap-1 font-mono text-[10.5px] text-red-600 dark:text-red-400 truncate max-w-[420px] mt-0.5"
                                    title={failure}
                                  >
                                    <AlertCircle className="w-3 h-3 shrink-0" />
                                    <span className="truncate">{failure}</span>
                                  </div>
                                )}
                              </div>
                            </div>
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-foreground/90 whitespace-nowrap @max-[780px]/table:hidden">
                            {meta?.label ?? config.config_type}
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] @max-[980px]/table:hidden">
                            {config.credential_id ? (
                              <span className="inline-flex items-center gap-1.5 min-w-0">
                                <KeyRound
                                  className="w-3 h-3 text-muted-foreground shrink-0"
                                  strokeWidth={1.5}
                                />
                                {canCredentials ? (
                                  <Link
                                    to={`${INGEST_CREDENTIALS_PATH}?cred=${encodeURIComponent(config.credential_id)}`}
                                    onClick={(e) => e.stopPropagation()}
                                    className="truncate max-w-[130px] text-foreground/90 hover:text-primary hover:underline"
                                    title={cred?.name ?? config.credential_id}
                                  >
                                    {cred?.name ?? config.credential_id}
                                  </Link>
                                ) : (
                                  <span
                                    className="truncate max-w-[130px] text-foreground/90"
                                    title={cred?.name ?? config.credential_id}
                                  >
                                    {cred?.name ?? config.credential_id}
                                  </span>
                                )}
                                <span
                                  className="text-muted-foreground"
                                  aria-label="Secret hidden"
                                >
                                  ••••
                                </span>
                              </span>
                            ) : (
                              <span className="text-muted-foreground">
                                {ambientAuthLabel(config.config_type)}
                              </span>
                            )}
                          </td>
                          <td className="px-3 py-2 whitespace-nowrap">
                            <StatusPill status={status} />
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] tabular-nums text-muted-foreground whitespace-nowrap @max-[1120px]/table:hidden">
                            {config.events_24h && config.events_24h > 0
                              ? `${fmtCount(config.events_24h)} events`
                              : '—'}
                          </td>
                          <td
                            className="px-3 py-2 text-right whitespace-nowrap"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <div className="inline-flex items-center gap-0.5">
                              {(canEdit || canCreate) &&
                                (!config.credential_id || canUseCredentials) && (
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  className="h-6 px-2 text-[11px] gap-1"
                                  disabled={isTesting}
                                  onClick={() => void handleQuickTest(config)}
                                  data-testid={`test-row-${config.id}`}
                                >
                                  {isTesting ? (
                                    <LoadingIcon className="w-3 h-3" />
                                  ) : (
                                    <Play className="w-3 h-3" />
                                  )}
                                  Test
                                </Button>
                              )}
                              {canEdit &&
                                (status === 'pulling'
                                  ? !config.deployed || canDeploy
                                  : !canDeploy || !config.credential_id || canUseCredentials) && (
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  className="h-6 px-2 text-[11px] gap-1"
                                  disabled={isToggling}
                                  onClick={() => void handleTogglePull(config)}
                                  data-testid={`toggle-row-${config.id}`}
                                >
                                  {status === 'pulling' ? (
                                    <>
                                      <Pause className="w-3 h-3" />
                                      Pause
                                    </>
                                  ) : (
                                    <>
                                      <Play className="w-3 h-3" />
                                      Start
                                    </>
                                  )}
                                </Button>
                              )}
                              <DropdownMenu>
                                <DropdownMenuTrigger asChild>
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    className="h-6 w-6 p-0"
                                    aria-label={`More actions for ${config.name}`}
                                  >
                                    <MoreHorizontal className="w-3.5 h-3.5" />
                                  </Button>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent align="end" className="w-48">
                                  <DropdownMenuItem onClick={() => openEdit(config)}>
                                    <Pencil className="w-3.5 h-3.5 mr-2" />
                                    Edit &amp; test samples
                                  </DropdownMenuItem>
                                  <DropdownMenuItem asChild>
                                    <Link to={sourceConfigPath(config.id)}>
                                      <ArrowUpRight className="w-3.5 h-3.5 mr-2" />
                                      Advanced routing &amp; history
                                    </Link>
                                  </DropdownMenuItem>
                                  {canDelete && (
                                    <>
                                      <DropdownMenuSeparator />
                                      <DropdownMenuItem
                                        className="text-red-600 focus:text-red-600"
                                        onClick={() => setDeleteTarget(config)}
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
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}
      </div>

      <Sheet
        open={sheet.mode !== 'closed'}
        onOpenChange={(open) => {
          if (!open) setSheet({ mode: 'closed' });
        }}
      >
        <SheetContent
          side="right"
          className="w-full sm:w-[600px] sm:max-w-[600px] p-0 gap-0 bg-card border-l border-border text-foreground flex flex-col"
          data-testid="cloud-pull-setup-sheet"
        >
          <SheetHeader className="border-b border-border px-5 py-4">
            <div className="flex items-center justify-between gap-2 pr-6">
              <SheetTitle className="text-[14.5px] font-semibold truncate">
                {sheet.mode === 'edit' ? sheet.config.name : 'Add cloud pull source'}
              </SheetTitle>
              {sheet.mode === 'edit' && (
                <StatusPill status={pullStatusOf(sheet.config)} />
              )}
            </div>
            <SheetDescription className="text-[11.5px] text-muted-foreground flex items-center justify-between gap-2">
              <span>
                {sheet.mode === 'edit'
                  ? 'Update connection details or credentials, peek live samples, and apply changes.'
                  : 'Paste your queue, topic, or subscription and credentials, verify with a live non-destructive peek, then save & start pulling.'}
              </span>
              {sheet.mode === 'edit' && (
                <Link
                  to={sourceConfigPath(sheet.config.id)}
                  className="inline-flex items-center gap-1 text-[11px] text-primary hover:underline shrink-0"
                  data-testid="cloud-pull-advanced-routing-link"
                >
                  Advanced routing
                  <ArrowUpRight className="w-3 h-3" />
                </Link>
              )}
            </SheetDescription>
          </SheetHeader>
          <div className="flex-1 min-h-0 overflow-y-auto px-5 py-4">
            {sheet.mode === 'create' && (
              <CloudPullSetup
                key={`create-${sheet.provider}`}
                initialProvider={sheet.provider}
                onComplete={() => setSheet({ mode: 'closed' })}
                onCancel={() => setSheet({ mode: 'closed' })}
              />
            )}
            {sheet.mode === 'edit' && (
              <CloudPullSetup
                key={`edit-${sheet.config.id}-${sheet.nonce}`}
                editingConfig={sheet.config}
                initialTestResult={sheet.initialTestResult}
                lockProvider
                onComplete={() => setSheet({ mode: 'closed' })}
                onCancel={() => setSheet({ mode: 'closed' })}
              />
            )}
          </div>
        </SheetContent>
      </Sheet>

      <ConfirmDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="Delete pull source"
        description={
          <>
            Delete <span className="font-medium text-foreground">{deleteTarget?.name}</span>?
            Pulling stops immediately. Any saved credential stays in the{' '}
            <span className="font-medium text-foreground">Credentials</span> tab.
          </>
        }
        confirmLabel="Delete"
        variant="danger"
        loading={deleteMutation.isPending}
        onConfirm={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
      />
    </LogSourcesPageShell>
  );
}

export default CloudPull;
