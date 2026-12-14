// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-504 — redesigned /rules/repositories.
//
// Three-pane port of design-ref/rule-repositories.html (sidebar / table /
// preview). API surfaces that aren't backed yet (per-run sync history, drift
// detection, test-run sparkline, NEW vs AVAILABLE distinction) are stubbed or
// hidden — see issue NAN-504 for the full carve-out.

import { Term } from '@/components/ui/term';
import { useEffect, useMemo, useState } from 'react';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { contentBranchFor } from '@/lib/schema-fields';
import { useNavigate } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ArrowUpRight, GitPullRequest } from 'lucide-react';
import { useSyncCompleteEffect } from '@/hooks/use-sync-complete';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { DetectionCodeTargetsDrawer } from '@/components/repositories/DetectionCodeTargetsDrawer';
import { ImportBundleButton } from '@/components/airgap/ImportBundleButton';
import { importRulesBundle } from '@/lib/api/airgap';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { TooltipProvider } from '@/components/ui/tooltip';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import { useAirGap } from '@/hooks/use-air-gap';
import type {
  CreateRepositoryRequest,
  ImportRequest,
  RuleRepository,
} from '@/lib/api/rule-repositories';
import { RepoSidebar } from '@/components/repositories/RepoSidebar';
import { RepoPreview } from '@/components/repositories/RepoPreview';
import { RepositoryFilters } from '@/components/repositories/RepositoryFilters';
import { filterRepositoryItems, ruleSourceTypes, sourceTypeCounts, type ImportStatusFilter } from '@/components/repositories/repository-filters';
import {
  ReposHeader,
  ReposTable,
  ReposToolbar,
  FilterRow,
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

export function RuleRepositories() {
  useDocumentTitle('Rule Repositories');
  const { toast } = useToast();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { hasPermission } = useAuth();

  // Detection-as-Code push targets (NAN-1745) — a push destination for AI-tuned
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

  const pushTargetsButton = canViewDac ? (
    <button
      type="button"
      onClick={() => setDacOpen(true)}
      className="h-[28px] px-3 rounded-md border border-border bg-card hover:bg-muted text-[11.5px] font-medium text-foreground/80 flex items-center gap-1.5 shrink-0"
    >
      <GitPullRequest className="w-[12px] h-[12px]" strokeWidth={1.5} />
      Push targets
    </button>
  ) : null;

  // Air-gap mode: rule repositories sync from Git over the internet, which is
  // unavailable offline. The page stays usable (browse + import); the egress
  // controls (connect-repo / sync-from-Git) are swapped for an offline
  // bundle-sync control that populates the catalog in place (NAN-1226).
  const airGap = useAirGap();

  const refetchCatalog = () => {
    queryClient.invalidateQueries({ queryKey: ['rule-repositories'] });
    queryClient.invalidateQueries({ queryKey: ['rule-repository-rules', activeRepoId] });
  };

  const [activeRepoId, setActiveRepoId] = useState<string | null>(null);
  const [activeCat, setActiveCat] = useState<CategoryCount['id']>('all');
  const [query, setQuery] = useState('');
  const [importStatus, setImportStatus] = useState<ImportStatusFilter>('all');
  const [selectedSourceTypes, setSelectedSourceTypes] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [selectedRuleId, setSelectedRuleId] = useState<string | null>(null);

  useEffect(() => {
    setActiveCat('all');
    setQuery('');
    setImportStatus('all');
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

  const { data: reposData, isLoading: reposLoading } = useQuery({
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

  const { data: rulesData = [], isLoading: rulesLoading, refetch: refetchRules } = useQuery({
    queryKey: ['rule-repository-rules', activeRepoId],
    queryFn: () => (activeRepoId ? api.ruleRepositories.listRules(activeRepoId) : Promise.resolve([])),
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

  const filtered = useMemo(() => filterRepositoryItems(ruleViews, {
    query,
    importStatus,
    selectedSourceTypes,
    sourceTypes: (rule) => ruleSourceTypes(rule.raw),
    searchText: (rule) => [rule.name, rule.desc, rule.source, ...rule.mitre].join(' '),
    inCategory: (rule) => activeCat === 'all' || rule.status.toLowerCase() === activeCat,
  }), [ruleViews, activeCat, query, importStatus, selectedSourceTypes]);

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
        ...(activeRepo ? [{ label: 'active repo', value: `${activeRepo.name} · ${activeRepo.raw.last_sync_status ?? 'idle'}` }] : []),
        ...(upstreamData?.total_count ? [{ label: 'updates', value: `${upstreamData.total_count} upstream updates` }] : []),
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
        filters: { category: activeCat, import_status: importStatus, query: query || null },
        selected_rule: focusedRepoRule ? { id: focusedRepoRule.id, name: focusedRepoRule.name, status: focusedRepoRule.status, mitre: focusedRepoRule.mitre.slice(0, 5) } : null,
        rules: filtered.slice(0, 15).map((r) => ({ id: r.id, name: r.name, status: r.status, mitre: r.mitre.slice(0, 3) })),
      },
    }),
    suggestions: ['Which rules in this repository have upstream updates or drift?', 'Which rules match our active log sources?'],
  });

  const sourceCounts = useMemo(() => sourceTypeCounts(ruleViews, (rule) => ruleSourceTypes(rule.raw)), [ruleViews]);
  const importedCount = ruleViews.filter((rule) => rule.raw.is_imported).length;

  const selectedRule = ruleViews.find((r) => r.id === selectedRuleId) ?? null;
  const selectedRules = filtered.filter((r) => selected.has(r.id));
  const categories = categoryCounts(ruleViews);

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

  const schemaMap = useSchemaFieldMap();
  const createMutation = useMutation({
    mutationFn: (req: CreateRepositoryRequest) => api.ruleRepositories.createRepository(req),
    onSuccess: (repo: RuleRepository) => {
      queryClient.invalidateQueries({ queryKey: ['rule-repositories'] });
      setActiveRepoId(repo.id);
      if (hasPermission('rule_repositories:sync')) {
        toast({ title: `${repo.name} added — syncing…` });
        // Kick off the first sync immediately so the rule list populates.
        api.ruleRepositories
          .syncRepository(repo.id)
          .then(() => queryClient.invalidateQueries({ queryKey: ['rule-repositories'] }))
          .catch((err: unknown) => {
            toast({
              title: 'Initial sync failed',
              description: err instanceof Error ? err.message : 'Unable to start repository sync',
              variant: 'destructive',
            });
          });
      } else {
        toast({ title: `${repo.name} added` });
      }
    },
    onError: (err: Error) => {
      toast({
        title: 'Failed to add repository',
        description: err.message,
        variant: 'destructive',
      });
    },
  });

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
      toast({ title: 'Rule imported', description: 'Opening editor…' });
      // Auto-nav to the new rule (matches old ImportRuleModal behavior).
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
      toast({ title: 'Failed to delete repository', description: err.message, variant: 'destructive' });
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
  // linked detection rule. Note: typeid prefixes differ — `rule_*` for the
  // detection rule, `rrule_*` for the repository_rule cache row.
  const openOrAct = (rule: RepoRuleView) => {
    const detectionRuleId = rule.raw.linked_detection_rule_id;
    if (detectionRuleId) {
      // NAN-5716: Resolve on a DRIFT rule opens the upstream merge modal.
      navigate(linkedRuleEditorPath(rule.status, detectionRuleId));
    } else {
      toast({
        title: 'Cannot open rule',
        description:
          'Marked imported but has no linked detection rule. Sync again.',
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
    // so the backend's overwrite-with-newer-upstream path runs (NAN-673). The
    // result toast tells the user whether the rule was actually updated or
    // already current. Other terminal statuses still open the editor for review.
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
      <div className="flex items-center justify-center py-16 text-muted-foreground text-[12px]">
        Loading repositories…
      </div>
    );
  }

  // Empty state — first-run with no repos.
  if (!activeRepo) {
    return (
      <TooltipProvider>
        <div className="-m-3 flex h-[calc(100%+1.5rem)] overflow-hidden min-h-0 flex-col [contain:layout]">
        <div className="border-b border-border bg-card/30 px-5 py-3.5 flex items-start gap-4">
          <div className="flex-1 min-w-0">
            <div className="text-[16.5px] font-semibold tracking-[-0.01em] text-foreground">
              <Term id="rule-repository">Rule repositories</Term>
            </div>
            <div className="text-[11.5px] text-muted-foreground mt-0.5 leading-relaxed max-w-[740px]">
              {airGap
                ? 'Offline deployment: import a signed rule bundle.'
                : 'Sync and import detection rules from Git.'}
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {pushTargetsButton}
            {airGap ? (
              <ImportBundleButton
                noun="rules"
                onUpload={importRulesBundle}
                onSynced={refetchCatalog}
              />
            ) : null}
          </div>
        </div>
        <div className="flex-1 flex items-center justify-center p-8 text-center">
          <div className="max-w-md">
            <div className="text-[14px] font-medium text-foreground mb-2">
              {airGap ? 'No rules synced yet' : 'No repositories connected'}
            </div>
            {airGap ? (
              <>
                <div className="text-[12px] text-muted-foreground leading-relaxed mb-4">
                  Air-gapped: import a signed rule bundle
                  (<code className="font-mono text-foreground/80">.tar.gz</code>).
                </div>
                <div className="flex items-center justify-center">
                  <ImportBundleButton
                    noun="rules"
                    onUpload={importRulesBundle}
                    onSynced={refetchCatalog}
                  />
                </div>
              </>
            ) : (
              <>
                <div className="text-[12px] text-muted-foreground leading-relaxed mb-4">
                  Follow the official{' '}
                  <code className="font-mono text-foreground/80">nano-rs/rules</code> catalog to sync rules.
                </div>
                {canManageRepos ? (
                <div className="flex items-center justify-center gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      createMutation.mutate({
                        name: 'nano rules',
                        url: 'https://github.com/nano-rs/rules',
                        description: 'Official nano detection rules in native nPL format',
                        // NAN-4903: OCSF installs follow `main`; UDM installs
                        // stay on the frozen `legacy/clickhouse` channel.
                        branch: contentBranchFor(schemaMap.profile),
                        rules_path: '',
                        rule_format: 'nanosiem',
                        // NAN-4940: the first-party catalogs follow upstream hourly.
                        auto_sync_enabled: true,
                        sync_interval_hours: 1,
                      })
                    }
                    disabled={createMutation.isPending || !schemaMap.ready}
                    className="h-[28px] px-3 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 text-[11.5px] font-medium"
                  >
                    {createMutation.isPending ? 'Adding…' : 'Add nano rules'}
                  </button>
                </div>
                ) : (
                  <div className="text-[11px] text-muted-foreground">
                    Ask an administrator to add the catalog.
                  </div>
                )}
              </>
            )}
          </div>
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
      <div className="-m-3 flex h-[calc(100%+1.5rem)] overflow-hidden min-h-0 flex-col [contain:layout]">
        <ReposHeader
        repo={activeRepo}
        onSyncNow={canSync ? () => syncMutation.mutate(activeRepo.id) : undefined}
        onOpenHistory={() => setHistoryOpen(true)}
        syncing={syncMutation.isPending && syncMutation.variables === activeRepo.id}
        pushTargetsSlot={pushTargetsButton}
        airgapSlot={
          airGap ? (
            <ImportBundleButton
              noun="rules"
              onUpload={importRulesBundle}
              onSynced={refetchCatalog}
            />
          ) : undefined
        }
      />

      <div
        className="flex-1 min-h-0 grid"
        style={{
          gridTemplateColumns: showPreview ? '240px 1fr 420px' : '240px 1fr',
        }}
      >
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

        <div className="flex flex-col min-h-0 min-w-0">
          <ReposToolbar
            selectedCount={selectedRules.length}
            totalShown={filtered.length}
            query={query}
            onQueryChange={setQuery}
            onBulkImport={() => setBulkOpen(true)}
            onBulkClear={() => setSelected(new Set())}
            bulkImportAccess={bulkImportAccess}
          />
          <FilterRow categories={categories} activeId={activeCat} onActivate={setActiveCat} />
          <RepositoryFilters
            importStatus={importStatus}
            onImportStatusChange={setImportStatus}
            importCounts={{ all: ruleViews.length, imported: importedCount, notImported: ruleViews.length - importedCount }}
            sourceCounts={sourceCounts}
            selectedSourceTypes={selectedSourceTypes}
            onSourceTypesChange={setSelectedSourceTypes}
            hasFilters={activeCat !== 'all' || importStatus !== 'all' || selectedSourceTypes.size > 0 || !!query}
            onClear={() => { setActiveCat('all'); setImportStatus('all'); setSelectedSourceTypes(new Set()); setQuery(''); }}
          />
          {(upstreamData?.total_count ?? 0) > 0 && activeCat !== 'updated' && (
            <button
              type="button"
              onClick={() => setActiveCat('updated')}
              className="border-b border-warning/30 bg-warning/5 px-3.5 py-2 flex items-center gap-2 text-left hover:bg-warning/10 transition"
            >
              <AlertTriangle className="w-[12px] h-[12px] text-warning shrink-0" strokeWidth={2} />
              <span className="text-[11.5px] text-warning font-medium">
                <span className="font-mono tabular-nums">{upstreamData?.total_count}</span>{' '}
                imported {upstreamData?.total_count === 1 ? 'rule has' : 'rules have'} upstream
                updates
              </span>
              <span className="ml-auto text-[10.5px] text-warning/80 font-mono flex items-center gap-1">
                Review <ArrowUpRight className="w-[10px] h-[10px]" strokeWidth={2} />
              </span>
            </button>
          )}
          {rulesLoading ? (
            <div className="flex-1 flex items-center justify-center text-[12px] text-muted-foreground">
              Loading rules…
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
