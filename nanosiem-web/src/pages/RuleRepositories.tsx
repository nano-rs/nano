// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6165: redesigned /rules/repositories page.
// Spacious single-scroll canvas matching the calibrated v2.7.4 UI language:
// inline repository header bar + 4 borderless stats, unified calm category tabs
// and filters, clean 6-column table, and a sticky same-page right preview box.

import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ArrowUpRight, GitPullRequest } from 'lucide-react';
import { useSyncCompleteEffect } from '@/hooks/use-sync-complete';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { DetectionCodeTargetsDrawer } from '@/components/repositories/DetectionCodeTargetsDrawer';
import { ImportBundleButton } from '@/components/airgap/ImportBundleButton';
import { importRulesBundle } from '@/lib/api/airgap';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Skeleton } from '@/components/ui/skeleton';
import { TooltipProvider } from '@/components/ui/tooltip';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import { useAirGap } from '@/hooks/use-air-gap';
import type { ImportRequest } from '@/lib/api/rule-repositories';
import { RepoSidebar } from '@/components/repositories/RepoSidebar';
import { RepoPreview } from '@/components/repositories/RepoPreview';
import { SourceTypeFilterMenu } from '@/components/repositories/RepositoryFilters';
import {
  filterRepositoryItems,
  ruleSourceTypes,
  sourceTypeCounts,
} from '@/components/repositories/repository-filters';
import { FilterPills } from '@/components/repositories/chips';
import {
  ReposBulkBar,
  ReposHeader,
  ReposTable,
} from '@/components/repositories/ReposTable';
import {
  BulkImportDrawer,
  FolderSelectionDrawer,
  SyncHistoryDrawer,
} from '@/components/repositories/RepoDrawers';
import {
  buildRepoView,
  buildRuleView,
  categoryCounts,
  linkedRuleEditorPath,
  type CategoryCount,
  type RepoRuleView,
  type RepoView,
} from '@/components/repositories/helpers';
import {
  detectionViewAccess,
  repositoryQueryEnabled,
  ruleDiffAccess,
  ruleDismissAccess,
  ruleImportAccess,
  rulePreviewAccess,
  sourceInventoryAccess,
  type ActionAccess,
} from '@/components/repositories/repository-action-policy';

function RulesTableSkeleton() {
  return (
    <div className="flex flex-col" aria-busy="true" aria-label="Loading repository rules">
      <div className="py-2.5 border-b border-input-border">
        <Skeleton className="h-4 w-44" />
      </div>
      {[0, 1, 2, 3, 4, 5].map((idx) => (
        <div
          key={idx}
          className="min-h-[52px] py-2.5 border-b border-border flex items-center justify-between gap-6"
        >
          <div className="flex flex-col gap-1.5 flex-1 max-w-[420px]">
            <Skeleton className="h-3.5 w-64" />
            <Skeleton className="h-3 w-48" />
          </div>
          <Skeleton className="h-3.5 w-24 hidden sm:block" />
          <Skeleton className="h-3.5 w-14" />
          <Skeleton className="h-3.5 w-16" />
          <Skeleton className="h-3.5 w-12" />
        </div>
      ))}
    </div>
  );
}

export function RuleRepositories() {
  useDocumentTitle('Rule repositories');
  const { toast } = useToast();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { hasPermission } = useAuth();

  // Detection-as-Code push targets (NAN-1745): a push destination for AI-tuned
  // rules, distinct from the pull-only rule repositories on this page.
  const canViewDac = hasPermission('detection_code_targets:view');
  const canManageDac = hasPermission('detection_code_targets:manage');
  // NAN-5709: the page opens on rule_repositories:view (every user); each write
  // control renders only for the permission its endpoint checks.
  const canSync = hasPermission('rule_repositories:sync');
  const canManageRepos = hasPermission('rule_repositories:manage');
  // Configure folders PUTs the repository (manage) and then syncs it (sync).
  const canConfigureFolders = canManageRepos && canSync;
  const previewAccess = rulePreviewAccess(hasPermission);
  const diffAccess = ruleDiffAccess(hasPermission);
  const dismissAccess = ruleDismissAccess(hasPermission);
  const liveRuleViewAccess = detectionViewAccess(hasPermission);
  const inventoryAccess = sourceInventoryAccess(hasPermission);
  const [dacOpen, setDacOpen] = useState(false);

  const rulesLinkSlot = liveRuleViewAccess.allowed ? (
    <Link
      to="/rules"
      className="h-8 px-2 inline-flex items-center text-[13px] leading-5 text-fg-2 hover:text-foreground transition-colors rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      Detection rules
    </Link>
  ) : null;

  const pushTargetsButton = canViewDac ? (
    <button
      type="button"
      onClick={() => setDacOpen(true)}
      className="h-8 px-3 rounded-md border border-input-border bg-transparent hover:bg-card/60 text-[13px] text-foreground inline-flex items-center gap-1.5 shrink-0 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      <GitPullRequest className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} aria-hidden="true" />
      Push targets
    </button>
  ) : null;

  // Air-gap mode: rule repositories sync from Git over the internet, which is
  // unavailable offline. The page stays usable (browse + import); the egress
  // controls (connect-repo / sync-from-Git) are swapped for an offline
  // bundle-sync control that populates the catalog in place (NAN-1226).
  const airGap = useAirGap();

  const [activeRepoId, setActiveRepoId] = useState<string | null>(null);
  const [activeCat, setActiveCat] = useState<CategoryCount['id']>('all');
  const [query, setQuery] = useState('');
  const [selectedSourceTypes, setSelectedSourceTypes] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [selectedRuleId, setSelectedRuleId] = useState<string | null>(null);

  const refetchCatalog = () => {
    queryClient.invalidateQueries({ queryKey: ['rule-repositories'] });
    queryClient.invalidateQueries({ queryKey: ['rule-repository-rules', activeRepoId] });
  };

  const airgapSlot = airGap ? (
    <ImportBundleButton
      noun="rules"
      onUpload={importRulesBundle}
      onSynced={refetchCatalog}
      className="h-8 text-[13px]"
    />
  ) : undefined;

  useEffect(() => {
    setActiveCat('all');
    setQuery('');
    setSelectedSourceTypes(new Set());
    setSelected(new Set());
  }, [activeRepoId]);

  const [historyOpen, setHistoryOpen] = useState(false);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [foldersRepoId, setFoldersRepoId] = useState<string | null>(null);
  const [deleteRepoId, setDeleteRepoId] = useState<string | null>(null);

  // ----------------------------------------------------------------
  // Queries
  // ----------------------------------------------------------------

  const {
    data: reposData,
    isLoading: reposLoading,
    error: reposError,
    refetch: refetchRepos,
  } = useQuery({
    queryKey: ['rule-repositories'],
    queryFn: () => api.ruleRepositories.listRepositories(),
    refetchInterval: (q) => {
      const repos = q.state.data?.repositories ?? [];
      return repos.some((r) => r.last_sync_status === 'syncing') ? 1500 : false;
    },
  });

  const repositories = useMemo(() => reposData?.repositories ?? [], [reposData]);

  // Auto-select first repo on initial load.
  useEffect(() => {
    if (!activeRepoId && repositories.length > 0) {
      setActiveRepoId(repositories[0].id);
    }
    if (activeRepoId && !repositories.find((r) => r.id === activeRepoId)) {
      setActiveRepoId(repositories[0]?.id ?? null);
    }
  }, [repositories, activeRepoId]);

  // Users with `detections:promote` never need frontmatter parsing for import
  // pre-checks, so they take the lightweight `?view=summary` list path (NAN-6182).
  // Users without `detections:promote` load full frontmatter so alerting/realtime
  // rules are accurately gated while staging+scheduled rules stay importable.
  const useSummaryList = hasPermission('detections:promote');

  const {
    data: rulesData = [],
    isLoading: rulesLoading,
    error: rulesError,
    refetch: refetchRules,
  } = useQuery({
    queryKey: ['rule-repository-rules', activeRepoId, useSummaryList ? 'summary' : 'full'],
    queryFn: () =>
      activeRepoId
        ? api.ruleRepositories.listRules(
            activeRepoId,
            useSummaryList ? { view: 'summary' } : undefined,
          )
        : Promise.resolve([]),
    enabled: !!activeRepoId,
  });

  // When the active repo finishes syncing, refetch its rule list and surface a
  // toast so the user sees fresh data + completion confirmation without reload.
  useSyncCompleteEffect(repositories, activeRepoId, (repo) => {
    refetchRules();
    queryClient.invalidateQueries({ queryKey: ['rule-repository-upstream', repo.id] });
    if (repo.last_sync_status === 'failed') {
      toast({
        title: 'Sync failed',
        description: repo.last_sync_error || 'See sync history for details.',
        variant: 'destructive',
      });
    } else {
      toast({
        title: 'Sync complete',
        description: `${repo.name} is up to date.`,
      });
    }
  });

  const { data: upstreamData } = useQuery({
    queryKey: ['rule-repository-upstream', activeRepoId],
    queryFn: () =>
      activeRepoId
        ? api.ruleRepositories.getUpstreamUpdates(activeRepoId)
        : Promise.resolve({ updates: [], total_count: 0 }),
    enabled: !!activeRepoId,
  });

  const { data: cachedSourceTypeRows = [] } = useQuery({
    queryKey: ['source-types'],
    queryFn: () => api.getSourceTypes(),
    enabled: repositoryQueryEnabled(inventoryAccess),
    staleTime: 5 * 60 * 1000,
  });
  const availableSourceTypes = useMemo(
    // A disabled query may still expose data cached before a role change.
    () => (inventoryAccess.allowed ? cachedSourceTypeRows : []).map(([s]) => s).sort(),
    [cachedSourceTypeRows, inventoryAccess.allowed],
  );

  // ----------------------------------------------------------------
  // View models
  // ----------------------------------------------------------------

  const upstreamByPath = useMemo(() => {
    const m = new Map<string, NonNullable<typeof upstreamData>['updates'][number]>();
    (upstreamData?.updates ?? []).forEach((u) => m.set(u.file_path, u));
    return m;
  }, [upstreamData]);

  const repoViews: RepoView[] = useMemo(() => {
    return repositories.map((r) => {
      const isActive = r.id === activeRepoId;
      const rules = isActive ? rulesData : [];
      const upstream = isActive ? upstreamData?.updates ?? [] : [];
      return buildRepoView(r, rules, upstream);
    });
  }, [repositories, rulesData, upstreamData, activeRepoId]);

  const activeRepo = repoViews.find((r) => r.id === activeRepoId) ?? null;

  const ruleViews: RepoRuleView[] = useMemo(() => {
    const fallbackCommit = activeRepo?.lastCommit.sha ?? '';
    return rulesData.map((r) => buildRuleView(r, upstreamByPath, fallbackCommit));
  }, [rulesData, upstreamByPath, activeRepo]);

  const filtered = useMemo(
    () =>
      filterRepositoryItems(ruleViews, {
        query,
        selectedSourceTypes,
        sourceTypes: (rule) => ruleSourceTypes(rule.raw),
        searchText: (rule) => [rule.name, rule.desc, rule.source, ...rule.mitre].join(' '),
        inCategory: (rule) => activeCat === 'all' || rule.status.toLowerCase() === activeCat,
      }),
    [ruleViews, activeCat, query, selectedSourceTypes],
  );

  const focusedRepoRule = selectedRuleId ? ruleViews.find((r) => r.id === selectedRuleId) ?? null : null;
  usePivtPage({
    icon: 'GitBranch',
    getContext: () => ({
      pageKey: 'rule-repositories',
      title: activeRepo ? `Rule Repo · ${activeRepo.name}` : 'Rule Repositories',
      entity: activeRepo ? { kind: 'rule_repository', id: activeRepo.id, name: activeRepo.name } : undefined,
      facts: [
        { label: 'repos', value: String(repositories.length) },
        { label: 'showing', value: `${filtered.length} of ${ruleViews.length} rules` },
        ...(activeRepo
          ? [{ label: 'active repo', value: `${activeRepo.name} · ${activeRepo.raw.last_sync_status ?? 'idle'}` }]
          : []),
        ...(upstreamData?.total_count
          ? [{ label: 'updates', value: `${upstreamData.total_count} upstream updates` }]
          : []),
      ],
      data: {
        active_repo: activeRepo
          ? {
              id: activeRepo.id,
              name: activeRepo.name,
              last_sync_status: activeRepo.raw.last_sync_status ?? null,
              last_sync_error: activeRepo.raw.last_sync_error ?? null,
              upstream_updates: upstreamData?.total_count ?? 0,
            }
          : null,
        filters: { category: activeCat, query: query || null },
        selected_rule: focusedRepoRule
          ? {
              id: focusedRepoRule.id,
              name: focusedRepoRule.name,
              status: focusedRepoRule.status,
              mitre: focusedRepoRule.mitre.slice(0, 5),
            }
          : null,
        rules: filtered.slice(0, 15).map((r) => ({
          id: r.id,
          name: r.name,
          status: r.status,
          mitre: r.mitre.slice(0, 3),
        })),
      },
    }),
    suggestions: [
      'Which rules in this repository have upstream updates or drift?',
      'Which rules match our active log sources?',
    ],
  });

  const sourceCounts = useMemo(
    () => sourceTypeCounts(ruleViews, (rule) => ruleSourceTypes(rule.raw)),
    [ruleViews],
  );

  const selectedRule = ruleViews.find((r) => r.id === selectedRuleId) ?? null;
  const selectedRules = filtered.filter((r) => selected.has(r.id));
  const categories = categoryCounts(ruleViews);

  const hasActiveFilters = activeCat !== 'all' || selectedSourceTypes.size > 0 || query.trim() !== '';
  const clearAllFilters = () => {
    setActiveCat('all');
    setSelectedSourceTypes(new Set());
    setQuery('');
  };

  const importIntent = (
    rule: RepoRuleView,
    mode?: 'staging' | 'live' | 'alerting',
  ) => ({
    outcome:
      rule.status === 'IMPORTED' || rule.status === 'DRIFT'
        ? ('skip' as const)
        : rule.status === 'UPDATED'
          ? ('update' as const)
          : ('create' as const),
    mode,
    rawContent: rule.raw.raw_content,
    summaryWithoutBody: useSummaryList && !rule.raw.raw_content,
  });

  const importAccessForRule = (
    rule: RepoRuleView,
    mode?: 'staging' | 'live' | 'alerting',
  ) => ruleImportAccess(hasPermission, [importIntent(rule, mode)]);

  const getRuleActionAccess = (rule: RepoRuleView): ActionAccess => {
    if (rule.status === 'UPDATED') return importAccessForRule(rule);
    if (rule.status === 'AVAILABLE' || rule.status === 'NEW') {
      return importAccessForRule(rule);
    }
    return liveRuleViewAccess;
  };

  const bulkImportAccess = ruleImportAccess(
    hasPermission,
    selectedRules
      .filter(
        (rule) =>
          rule.status !== 'IMPORTED' && rule.status !== 'DRIFT' && rule.status !== 'DELETED',
      )
      .map((rule) => importIntent(rule, 'staging')),
  );

  const accessForBulkItems = (
    items: {
      path: string;
      mode?: string;
    }[],
  ): ActionAccess =>
    ruleImportAccess(
      hasPermission,
      items.flatMap((item) => {
        const rule = selectedRules.find((candidate) => candidate.raw.file_path === item.path);
        if (!rule) return [];
        const mode =
          item.mode === 'live' || item.mode === 'alerting' ? item.mode : 'staging';
        return [importIntent(rule, mode)];
      }),
    );

  const showDeniedAction = (title: string, access: ActionAccess) => {
    toast({
      title,
      description: access.reason ?? 'This action is not available.',
      variant: 'destructive',
    });
  };

  // ----------------------------------------------------------------
  // Mutations
  // ----------------------------------------------------------------

  const syncMutation = useMutation({
    mutationFn: (id: string) => api.ruleRepositories.syncRepository(id),
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['rule-repositories'] });
      toast({ title: 'Sync started', description: result.message });
    },
    onError: (err: Error) => {
      toast({ title: 'Sync failed to start', description: err.message, variant: 'destructive' });
    },
  });

  const importMutation = useMutation({
    mutationFn: ({ repoId, path, req }: { repoId: string; path: string; req: ImportRequest }) =>
      api.ruleRepositories.importRule(repoId, path, req),
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['rule-repository-rules', activeRepoId] });
      queryClient.invalidateQueries({ queryKey: ['rule-repositories'] });
      queryClient.invalidateQueries({ queryKey: ['detection-rules'] });
      toast({ title: 'Rule imported', description: 'Opening editor...' });
      if (result.detection_rule_id) {
        navigate(`/rules/editor/${result.detection_rule_id}`);
      }
    },
    onError: (err: Error) => {
      toast({ title: 'Import failed', description: err.message, variant: 'destructive' });
    },
  });

  const batchImportMutation = useMutation({
    mutationFn: async ({
      repoId,
      items,
    }: {
      repoId: string;
      items: {
        path: string;
        severity?: string;
        mode?: string;
        merge_to_single_source_type?: string;
      }[];
    }) => api.ruleRepositories.batchImport(repoId, items),
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['rule-repository-rules', activeRepoId] });
      queryClient.invalidateQueries({ queryKey: ['rule-repository-upstream', activeRepoId] });
      queryClient.invalidateQueries({ queryKey: ['rule-repositories'] });
      const parts: string[] = [];
      if (result.imported > 0) parts.push(`${result.imported} imported`);
      if (result.updated > 0) parts.push(`${result.updated} updated`);
      if (result.skipped > 0) parts.push(`${result.skipped} skipped`);
      if (result.failed.length > 0) parts.push(`${result.failed.length} failed`);
      toast({
        title: 'Bulk import complete',
        description: parts.join(' · ') || 'No changes',
        variant: result.failed.length > 0 ? 'destructive' : 'default',
      });
      setBulkOpen(false);
      setSelected(new Set());
    },
    onError: (err: Error) => {
      toast({ title: 'Bulk import failed', description: err.message, variant: 'destructive' });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.ruleRepositories.deleteRepository(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['rule-repositories'] });
      setDeleteRepoId(null);
      if (deleteRepoId === activeRepoId) setActiveRepoId(null);
      toast({ title: 'Repository deleted' });
    },
    onError: (err: Error) => {
      toast({
        title: 'Failed to delete repository',
        description: err.message,
        variant: 'destructive',
      });
    },
  });

  // ----------------------------------------------------------------
  // Handlers
  // ----------------------------------------------------------------

  const toggleSelect = (id: string) => {
    setSelected((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  };

  const toggleSelectAll = (sel: boolean) => {
    if (sel) {
      setSelected(new Set(filtered.filter((r) => r.status !== 'DELETED').map((r) => r.id)));
    } else {
      setSelected(new Set());
    }
  };

  // For non-import statuses (IMPORTED / UPDATED / DRIFT / DELETED): open the
  // linked detection rule. Typeid prefixes differ: `rule_*` for the detection
  // rule, `rrule_*` for the repository_rule cache row.
  const openOrAct = (rule: RepoRuleView) => {
    const detectionRuleId = rule.raw.linked_detection_rule_id;
    if (detectionRuleId) {
      // NAN-5716: Resolve on a DRIFT rule opens the upstream merge modal.
      navigate(linkedRuleEditorPath(rule.status, detectionRuleId));
    } else {
      toast({
        title: 'Cannot open rule',
        description: 'Marked imported but has no linked detection rule. Sync again.',
        variant: 'destructive',
      });
    }
  };

  const handleRowAction = (rule: RepoRuleView) => {
    const access = getRuleActionAccess(rule);
    if (!access.allowed) {
      showDeniedAction('Action unavailable', access);
      return;
    }

    // UPDATED rules go through the same import endpoint as a single-item batch
    // so the backend's overwrite-with-newer-upstream path runs (NAN-673).
    if (rule.status === 'UPDATED') {
      if (!activeRepoId) return;
      batchImportMutation.mutate({
        repoId: activeRepoId,
        items: [{ path: rule.raw.file_path }],
      });
      return;
    }
    if (
      rule.status === 'IMPORTED' ||
      rule.status === 'DELETED' ||
      rule.status === 'DRIFT'
    ) {
      openOrAct(rule);
      return;
    }
    if (!activeRepoId) return;
    // Quick row-import: defaults only, no source-type rewrites. Rich import
    // happens through the preview pane via handlePreviewImport.
    importMutation.mutate({
      repoId: activeRepoId,
      path: rule.raw.file_path,
      req: {},
    });
  };

  const handlePreviewImport = (req: ImportRequest) => {
    if (!activeRepoId || !selectedRule) return;
    const mode =
      req.mode === 'live' || req.mode === 'alerting' ? req.mode : 'staging';
    const access = importAccessForRule(selectedRule, mode);
    if (!access.allowed) {
      showDeniedAction('Import unavailable', access);
      return;
    }
    importMutation.mutate({
      repoId: activeRepoId,
      path: selectedRule.raw.file_path,
      req,
    });
  };

  const handleBulkConfirm = (
    items: {
      path: string;
      severity?: string;
      mode?: string;
      merge_to_single_source_type?: string;
    }[],
  ) => {
    if (!activeRepoId) return;
    const access = accessForBulkItems(items);
    if (!access.allowed) {
      showDeniedAction('Bulk import unavailable', access);
      return;
    }
    batchImportMutation.mutate({ repoId: activeRepoId, items });
  };

  // ----------------------------------------------------------------
  // Render
  // ----------------------------------------------------------------

  const isPageLoading = reposLoading && repositories.length === 0;
  const showPreview = !!selectedRule;

  if (isPageLoading) {
    return (
      <TooltipProvider>
        <div className="w-full px-6 pt-5 pb-6">
          <ReposHeader
            rulesLinkSlot={rulesLinkSlot}
            pushTargetsSlot={pushTargetsButton}
            airgapSlot={airgapSlot}
          />
          <div className="mt-6">
            <RulesTableSkeleton />
          </div>
        </div>
      </TooltipProvider>
    );
  }

  if (reposError && !reposData) {
    return (
      <TooltipProvider>
        <div className="w-full px-6 pt-5 pb-6">
          <ReposHeader
            rulesLinkSlot={rulesLinkSlot}
            pushTargetsSlot={pushTargetsButton}
            airgapSlot={airgapSlot}
          />
          <div
            role="alert"
            className="mt-8 py-8 flex flex-col items-center justify-center gap-2 text-center"
          >
            <AlertTriangle className="w-5 h-5 text-destructive" strokeWidth={1.5} aria-hidden="true" />
            <div className="text-[14px] font-medium text-foreground">
              Could not load rule repositories
            </div>
            <div className="font-mono text-[12px] text-muted-foreground break-all max-w-[520px]">
              {reposError instanceof Error ? reposError.message : 'An unexpected error occurred.'}
            </div>
            <button
              type="button"
              onClick={() => void refetchRepos()}
              className="mt-2 h-8 px-3 rounded-md border border-input-border text-[13px] text-foreground hover:bg-card/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              Retry
            </button>
          </div>
          <DetectionCodeTargetsDrawer
            open={dacOpen}
            onClose={() => setDacOpen(false)}
            canManage={canManageDac}
          />
        </div>
      </TooltipProvider>
    );
  }

  // Empty state: first-run or offline with no synced repositories yet.
  if (!activeRepo) {
    return (
      <TooltipProvider>
        <div className="w-full px-6 pt-5 pb-6">
          <ReposHeader
            rulesLinkSlot={rulesLinkSlot}
            pushTargetsSlot={pushTargetsButton}
            airgapSlot={airgapSlot}
            description={
              airGap
                ? 'Offline deployment. Import a signed rule bundle to populate your catalog.'
                : undefined
            }
          />

          <div className="mt-10 py-8 flex flex-col items-start gap-2 max-w-lg">
            <h2 className="m-0 text-[14px] font-medium text-foreground">
              {airGap ? 'No rules synced yet' : 'Rule catalog syncing...'}
            </h2>
            {airGap ? (
              <>
                <p className="m-0 text-[13px] text-muted-foreground leading-relaxed">
                  Air-gapped deployment: import a signed rule bundle (
                  <code className="font-mono text-foreground">.tar.gz</code>) to browse and import
                  rules offline.
                </p>
                <div className="mt-3">
                  <ImportBundleButton
                    noun="rules"
                    onUpload={importRulesBundle}
                    onSynced={refetchCatalog}
                    className="h-8 text-[13px]"
                  />
                </div>
              </>
            ) : (
              <p className="m-0 text-[13px] text-muted-foreground leading-relaxed">
                Official <span className="font-mono text-foreground">nano</span> detection rules
                sync automatically through{' '}
                <span className="font-mono text-foreground">app.nano.rs</span>, usually under a
                minute on first boot.
              </p>
            )}
          </div>

          <DetectionCodeTargetsDrawer
            open={dacOpen}
            onClose={() => setDacOpen(false)}
            canManage={canManageDac}
          />
        </div>
      </TooltipProvider>
    );
  }

  return (
    <TooltipProvider>
      <div className="w-full px-6 pt-5 pb-6">
        <ReposHeader
          rulesLinkSlot={rulesLinkSlot}
          pushTargetsSlot={pushTargetsButton}
          airgapSlot={airgapSlot}
        />

        <RepoSidebar
          repos={repoViews}
          activeRepoId={activeRepoId}
          onActivate={(id) => {
            setActiveRepoId(id);
            setSelectedRuleId(null);
            setSelected(new Set());
          }}
          onSyncNow={canSync ? (id) => syncMutation.mutate(id) : undefined}
          onOpenHistory={(id) => {
            setActiveRepoId(id);
            setHistoryOpen(true);
          }}
          onConfigureFolders={
            canConfigureFolders
              ? (id) => {
                  setActiveRepoId(id);
                  setFoldersRepoId(id);
                }
              : undefined
          }
          syncingId={syncMutation.isPending ? (syncMutation.variables as string) : null}
        />

        {/* Unified calm category tabs + filter controls */}
        <div className="mt-6 flex flex-wrap items-center gap-x-3 gap-y-2">
          <FilterPills categories={categories} activeId={activeCat} onActivate={setActiveCat} />
          <div className="flex flex-1 min-w-[260px] flex-wrap items-center justify-end gap-2">
            <input
              type="search"
              aria-label="Search repository rules"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search rules, MITRE, source..."
              className="h-8 flex-1 min-w-[200px] max-w-[360px] px-3 rounded-md border border-input-border bg-card text-[13px] text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring focus:border-primary/60 transition-colors"
            />
            <SourceTypeFilterMenu
              sourceCounts={sourceCounts}
              selectedSourceTypes={selectedSourceTypes}
              onSourceTypesChange={setSelectedSourceTypes}
            />
            {hasActiveFilters && (
              <button
                type="button"
                onClick={clearAllFilters}
                className="min-h-[24px] px-1 text-[13px] text-primary hover:underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
              >
                Clear
              </button>
            )}
          </div>
        </div>

        {/* Inline bulk selection bar (shown only when rows are selected) */}
        {selectedRules.length > 0 && (
          <ReposBulkBar
            selectedCount={selectedRules.length}
            onBulkImport={() => setBulkOpen(true)}
            onBulkClear={() => setSelected(new Set())}
            bulkImportAccess={bulkImportAccess}
          />
        )}

        {/* Calm upstream updates callout */}
        {(upstreamData?.total_count ?? 0) > 0 && activeCat !== 'updated' && (
          <button
            type="button"
            onClick={() => setActiveCat('updated')}
            className="mt-3 w-full px-3 py-2 rounded-md border border-warning/30 bg-warning/5 hover:bg-warning/10 flex items-center gap-2 text-left text-[12.5px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <AlertTriangle
              className="w-3.5 h-3.5 text-warning shrink-0"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <span className="text-foreground">
              <span className="font-mono font-medium tabular-nums text-warning">
                {upstreamData?.total_count}
              </span>{' '}
              imported {upstreamData?.total_count === 1 ? 'rule has' : 'rules have'} upstream
              updates
            </span>
            <span className="ml-auto text-[12.5px] font-medium text-warning inline-flex items-center gap-1 shrink-0">
              Review <ArrowUpRight className="w-3.5 h-3.5" strokeWidth={1.75} aria-hidden="true" />
            </span>
          </button>
        )}

        {/* Main split: clean 6-column table + same-page sticky right preview box */}
        <div className="mt-4 flex flex-col lg:flex-row items-start gap-6">
          <div className="w-full flex-1 min-w-0">
            {rulesLoading ? (
              <RulesTableSkeleton />
            ) : rulesError && rulesData.length === 0 ? (
              <div
                role="alert"
                className="py-10 flex flex-col items-start gap-2"
              >
                <div className="text-[14px] font-medium text-foreground">
                  Could not load repository rules
                </div>
                <div className="font-mono text-[12px] text-muted-foreground break-all max-w-[520px]">
                  {rulesError instanceof Error ? rulesError.message : 'An unexpected error occurred.'}
                </div>
                <button
                  type="button"
                  onClick={() => void refetchRules()}
                  className="mt-1 h-8 px-3 rounded-md border border-input-border text-[13px] text-foreground hover:bg-card/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  Retry
                </button>
              </div>
            ) : (
              <ReposTable
                rules={filtered}
                selected={new Set(selectedRules.map((rule) => rule.id))}
                selectedRuleId={selectedRuleId}
                onToggleSelect={toggleSelect}
                onToggleSelectAll={toggleSelectAll}
                onSelectRule={setSelectedRuleId}
                onAction={handleRowAction}
                getActionAccess={getRuleActionAccess}
                activeCat={activeCat}
                hasActiveFilters={hasActiveFilters}
                onClearFilters={clearAllFilters}
              />
            )}
          </div>

          {showPreview && (
            <RepoPreview
              rule={selectedRule}
              repositoryId={activeRepoId}
              availableSourceTypes={availableSourceTypes}
              onClose={() => setSelectedRuleId(null)}
              onImport={handlePreviewImport}
              onAction={openOrAct}
              importing={importMutation.isPending}
              previewAccess={previewAccess}
              diffAccess={diffAccess}
              dismissAccess={dismissAccess}
              getImportAccess={(mode) =>
                selectedRule
                  ? importAccessForRule(selectedRule, mode)
                  : ruleImportAccess(hasPermission, [])
              }
              primaryActionAccess={liveRuleViewAccess}
              inventoryAccess={inventoryAccess}
            />
          )}
        </div>

        <SyncHistoryDrawer
          open={historyOpen}
          onClose={() => setHistoryOpen(false)}
          repo={activeRepo}
          syncing={syncMutation.isPending && syncMutation.variables === activeRepo.id}
          onSyncNow={canSync ? (id) => syncMutation.mutate(id) : undefined}
        />

        <BulkImportDrawer
          open={bulkOpen}
          onClose={() => setBulkOpen(false)}
          rules={selectedRules}
          availableSourceTypes={availableSourceTypes}
          onConfirm={handleBulkConfirm}
          getImportAccess={accessForBulkItems}
          progress={
            batchImportMutation.isPending
              ? { running: true, total: selectedRules.length }
              : undefined
          }
        />

        <FolderSelectionDrawer
          repository={repositories.find((r) => r.id === foldersRepoId) ?? null}
          open={!!foldersRepoId}
          onClose={() => setFoldersRepoId(null)}
          onSyncStarted={() => {
            queryClient.invalidateQueries({ queryKey: ['rule-repositories'] });
            setFoldersRepoId(null);
          }}
        />

        <ConfirmDialog
          open={!!deleteRepoId}
          onOpenChange={() => setDeleteRepoId(null)}
          variant="danger"
          title="Remove repository"
          description="All cached rules will be deleted. You can re-add it later to sync again."
          confirmLabel="Remove"
          onConfirm={() => deleteRepoId && deleteMutation.mutate(deleteRepoId)}
        />

        <DetectionCodeTargetsDrawer
          open={dacOpen}
          onClose={() => setDacOpen(false)}
          canManage={canManageDac}
        />
      </div>
    </TooltipProvider>
  );
}

export default RuleRepositories;
