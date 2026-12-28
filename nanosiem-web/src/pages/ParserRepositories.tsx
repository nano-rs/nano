// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-526 — redesigned /ingestion/log-sources/repositories.
//
// Three-pane port of design-ref/repositories.html (sidebar / table / preview)
// modeled on the already-shipped Rule Repositories page (NAN-504). Preserves
// every legacy behavior:
//
//   • 3s sync polling while any repo is `syncing`
//   • per-repo manual sync, delete (with confirm), upstream-updates banner
//   • Update & Deploy All orchestration (apply-all → deploy each updated source)
//   • Per-parser upstream diff modal
//   • Routing-rule auto-creation on import success
//   • Batch import (delegated to the existing BatchImportParsersModal)
//
// New from the mock and built out where the backend already supports it:
//
//   • Status set: AVAILABLE / UPDATED / IMPORTED / DRIFT (DELETED hidden until
//     backend tracks upstream removals)
//   • Filter pills, three-pane responsive layout, syntax-highlighted VRL, schema
//     extraction from VRL
//   • Sidebar stats grid (total / used / upd / drift)

import { useEffect, useMemo, useState } from 'react';
import { Navigate, useNavigate, useSearchParams } from 'react-router-dom';
import { useSyncCompleteEffect } from '@/hooks/use-sync-complete';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ArrowUpRight, ChevronDown, Eye, Rocket } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { FilterTabs } from '@/components/ui/filter-tabs';
import { Input } from '@/components/ui/input';
import { Notice } from '@/components/ui/notice';
import { Skeleton } from '@/components/ui/skeleton';
import { TooltipProvider } from '@/components/ui/tooltip';
import { ImportBundleButton } from '@/components/airgap/ImportBundleButton';
import { importParserBundle } from '@/lib/api/airgap';
import { cn } from '@/lib/utils';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { api } from '@/lib/api';
import { useAirGap } from '@/hooks/use-air-gap';
import type {
  ParserImportPreview,
} from '@/lib/api/parser-repositories';
import type { SourceConfiguration } from '@/lib/api/types';
import { ParserUpstreamDiffModal } from '@/components/repositories/ParserUpstreamDiffModal';
import { BatchImportParsersModal } from '@/components/parser-repositories/BatchImportParsersModal';
import { ParserRepoSidebar } from '@/components/parser-repositories/ParserRepoSidebar';
import { SourceTypeFilterMenu } from '@/components/repositories/RepositoryFilters';
import { filterRepositoryItems, sourceTypeCounts } from '@/components/repositories/repository-filters';
import {
  ReposBulkBar,
  ReposHeader,
  ReposTable,
} from '@/components/parser-repositories/ParserReposTable';
import { ParserRepoPreview } from '@/components/parser-repositories/ParserRepoPreview';
import { SyncHistoryDrawer } from '@/components/parser-repositories/ParserRepoDrawers';
import {
  buildParserView,
  buildRepoView,
  categoryCounts,
  type CategoryCount,
  type ParserRepoView,
  type RepoParserView,
} from '@/components/parser-repositories/helpers';
import { PermissionAction } from '@/components/repositories/PermissionAction';
import {
  logSourceViewAccess,
  logSourceDeployAccess,
  parserApplyAccess,
  parserDiffAccess,
  parserDismissAccess,
  parserImportAccess,
  parserPreviewAccess,
  repositoryQueryEnabled,
  sourceConfigInventoryAccess,
  type ActionAccess,
} from '@/components/repositories/repository-action-policy';
import { ingestionMethodForConfigType } from '@/lib/log-source-transports';

// NAN-6036: the config_type -> ingestion_method table lives in
// lib/log-source-transports so the Add source wizard uses the same one.

export function ParserRepositories() {
  useDocumentTitle('Parser Repositories');
  const { toast } = useToast();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const queryClient = useQueryClient();
  const { hasPermission } = useAuth();
  const canManageRepos = hasPermission('parser_repositories:manage');
  const canSyncRepos = hasPermission('parser_repositories:sync');
  // NAN-6185: Parser Repositories is now strictly the Git-synced parser catalog.
  // Redirect legacy `?view=forge` bookmarks/links to Log Sources:
  // - With `?parser=` -> `/ingestion/log-sources?etch_parser=<name>(&revision=<rev>)`
  // - Without `?parser=` -> `/ingestion/log-sources?workbench=1` (full unscoped Etch workbench)
  const legacyForgeRedirect = useMemo(() => {
    if (searchParams.get('view') !== 'forge') return null;
    const next = new URLSearchParams();
    const parser = searchParams.get('parser')?.trim();
    const revision = searchParams.get('revision')?.trim();
    if (parser) {
      next.set('etch_parser', parser);
      if (revision) next.set('revision', revision);
    } else {
      next.set('workbench', '1');
    }
    return `/ingestion/log-sources?${next.toString()}`;
  }, [searchParams]);
  const previewAccess = parserPreviewAccess(hasPermission);
  const diffAccess = parserDiffAccess(hasPermission);
  const dismissAccess = parserDismissAccess(hasPermission);
  const applyAccess = parserApplyAccess(hasPermission);
  const updateAndDeployAccess = parserApplyAccess(hasPermission, true);
  const viewLogSourceAccess = logSourceViewAccess(hasPermission);
  const deployAccess = logSourceDeployAccess(hasPermission);
  const configInventoryAccess = sourceConfigInventoryAccess(hasPermission);

  // Air-gap mode: parser repositories sync from Git over the internet, which is
  // unavailable offline. The page stays usable (browse + import); the egress
  // controls (connect-repo / sync-from-Git) are swapped for an offline
  // bundle-sync control that populates the catalog in place (NAN-1226).
  const airGap = useAirGap();

  const refetchCatalog = () => {
    queryClient.invalidateQueries({ queryKey: ['parser-repositories'] });
    queryClient.invalidateQueries({ queryKey: ['parser-repository-parsers', activeRepoId] });
  };

  const [activeRepoId, setActiveRepoId] = useState<string | null>(null);
  const [activeCat, setActiveCat] = useState<CategoryCount['id']>('all');
  const [query, setQuery] = useState('');
  const [selectedSourceTypes, setSelectedSourceTypes] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [selectedParserId, setSelectedParserId] = useState<string | null>(null);

  useEffect(() => {
    setActiveCat('all');
    setQuery('');
    setSelectedSourceTypes(new Set());
    setSelected(new Set());
  }, [activeRepoId]);

  const [historyOpen, setHistoryOpen] = useState(false);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [deleteRepoId, setDeleteRepoId] = useState<string | null>(null);
  const [diffModalLogSourceId, setDiffModalLogSourceId] = useState<string | null>(null);

  // Per-parser preview state
  const [importMode, setImportMode] = useState<'linked' | 'forked'>('linked');
  const [selectedConfigId, setSelectedConfigId] = useState<string | null>(null);
  const [sourceTypeInput, setSourceTypeInput] = useState('');
  const [importPreview, setImportPreview] = useState<ParserImportPreview | null>(null);

  const [showUpstreamList, setShowUpstreamList] = useState(false);
  const [updateDeployProgress, setUpdateDeployProgress] = useState<string | null>(null);

  // ----------------------------------------------------------------
  // Queries
  // ----------------------------------------------------------------

  const {
    data: reposData,
    isLoading: reposLoading,
    isError: reposIsError,
    error: reposError,
    refetch: refetchRepos,
  } = useQuery({
    queryKey: ['parser-repositories'],
    queryFn: () => api.parserRepositories.listRepositories(),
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

  const {
    data: parsersData = [],
    isLoading: parsersLoading,
    isError: parsersIsError,
    error: parsersError,
    refetch: refetchParsers,
  } = useQuery({
    queryKey: ['parser-repository-parsers', activeRepoId],
    queryFn: () =>
      activeRepoId
        ? api.parserRepositories.listParsers(activeRepoId)
        : Promise.resolve([]),
    enabled: !!activeRepoId,
  });

  const { data: upstreamData, refetch: refetchUpstream } = useQuery({
    queryKey: ['parser-upstream-updates', activeRepoId],
    queryFn: () =>
      activeRepoId
        ? api.parserRepositories.getUpstreamUpdates(activeRepoId)
        : Promise.resolve({ updates: [] }),
    enabled: !!activeRepoId,
  });

  const { data: cachedSourceConfigs = [] } = useQuery<SourceConfiguration[]>({
    queryKey: ['source-configs-repository-import'],
    queryFn: () => api.listSourceConfigs(),
    enabled: repositoryQueryEnabled(configInventoryAccess),
    staleTime: 60_000,
  });
  const sourceConfigs = useMemo(
    // A disabled query may still expose data cached before a role change.
    () => (configInventoryAccess.allowed ? cachedSourceConfigs : []),
    [cachedSourceConfigs, configInventoryAccess.allowed],
  );
  const deployedConfigs = useMemo(
    () => sourceConfigs.filter((config) => config.deployed),
    [sourceConfigs],
  );
  const sourceConfigTypes = configInventoryAccess.allowed
    ? sourceConfigs.map((config) => config.config_type)
    : null;

  // When the active repo finishes syncing, refresh parser list + upstream
  // updates and show a result toast (count of pending upstream changes if any).
  useSyncCompleteEffect(repositories, activeRepoId, (repo) => {
    refetchParsers();
    refetchUpstream().then((result) => {
      const count = result.data?.updates?.length ?? 0;
      if (repo.last_sync_status === 'failed') {
        toast({
          title: 'Sync failed',
          description: repo.last_sync_error || 'See sync history for details.',
          variant: 'destructive',
        });
      } else if (count > 0) {
        setShowUpstreamList(true);
        toast({
          title: 'Sync complete',
          description: `${count} parser${count !== 1 ? 's have' : ' has'} upstream changes available.`,
        });
      } else {
        toast({ title: 'Sync complete', description: 'All parsers are up to date.' });
      }
    });
  });

  // ----------------------------------------------------------------
  // View models
  // ----------------------------------------------------------------

  const upstreamByPath = useMemo(() => {
    const m = new Map<string, NonNullable<typeof upstreamData>['updates'][number]>();
    (upstreamData?.updates ?? []).forEach((u) => m.set(u.file_path, u));
    return m;
  }, [upstreamData]);

  const repoViews: ParserRepoView[] = useMemo(() => {
    return repositories.map((r) => {
      const isActive = r.id === activeRepoId;
      const parsers = isActive ? parsersData : [];
      const upstream = isActive ? (upstreamData?.updates ?? []) : [];
      return buildRepoView(r, parsers, upstream);
    });
  }, [repositories, parsersData, upstreamData, activeRepoId]);

  const activeRepo = repoViews.find((r) => r.id === activeRepoId) ?? null;

  const parserViews: RepoParserView[] = useMemo(() => {
    const fallbackCommit = activeRepo?.lastCommit.sha ?? '';
    return parsersData.map((p) => buildParserView(p, upstreamByPath, fallbackCommit));
  }, [parsersData, upstreamByPath, activeRepo]);

  const filtered = useMemo(() => filterRepositoryItems(parserViews, {
    query,
    selectedSourceTypes,
    sourceTypes: (parser) => [parser.sourceType],
    searchText: (parser) => [parser.name, parser.desc, parser.sourceType, parser.vendor ?? '', parser.product ?? '', parser.category ?? ''].join(' '),
    inCategory: (parser) => activeCat === 'all' || parser.status.toLowerCase() === activeCat,
  }), [parserViews, activeCat, query, selectedSourceTypes]);

  const sourceCounts = useMemo(() => sourceTypeCounts(parserViews, (parser) => [parser.sourceType]), [parserViews]);
  const importedCount = parserViews.filter((parser) => parser.raw.is_imported).length;

  const selectedParser = parserViews.find((p) => p.id === selectedParserId) ?? null;

  usePivtPage({
    icon: 'GitBranch',
    getContext: () => ({
      pageKey: 'parser-repositories',
      title: activeRepo ? `Parser Repo — ${activeRepo.name}` : 'Parser Repositories',
      entity: selectedParser ? { kind: 'repo_parser', id: selectedParser.id, name: selectedParser.name } : undefined,
      facts: [
        { label: 'view', value: 'catalog' },
        { label: 'parsers', value: `${filtered.length} of ${parserViews.length} (${importedCount} imported)` },
        ...(activeRepo ? [{ label: 'repo', value: `${activeRepo.name} (${activeRepo.raw.last_sync_status ?? 'idle'})` }] : []),
        ...(selectedParser ? [{ label: 'selected', value: `${selectedParser.name} (${selectedParser.sourceType})` }] : []),
      ],
      data: {
        active_view: 'catalog',
        active_repo: activeRepo
          ? {
              id: activeRepo.id,
              name: activeRepo.name,
              last_sync_status: activeRepo.raw.last_sync_status ?? null,
              last_sync_error: activeRepo.raw.last_sync_error ?? null,
              upstream_updates: upstreamData?.updates?.length ?? 0,
            }
          : null,
        filters: { category: activeCat, query: query || null },
        selected_parser: selectedParser
          ? {
              id: selectedParser.id,
              name: selectedParser.name,
              source_type: selectedParser.sourceType,
              status: selectedParser.status,
              vendor: selectedParser.vendor ?? null,
              product: selectedParser.product ?? null,
            }
          : null,
        parsers: filtered.slice(0, 15).map((p) => ({
          id: p.id,
          name: p.name,
          source_type: p.sourceType,
          status: p.status,
        })),
      },
    }),
    suggestions: [
      'Which parsers have upstream updates or local drift?',
      'Help me pick or forge an OCSF parser for a new log source',
    ],
  });
  const selectedRawParsers = useMemo(
    () => filtered.filter((p) => selected.has(p.id)).map((p) => p.raw),
    [filtered, selected],
  );
  const categories = categoryCounts(parserViews);

  const ingestionMethodForConfig = (configId: string | null): string => {
    const selectedConfig = sourceConfigs.find((config) => config.id === configId);
    return selectedConfig
      ? (ingestionMethodForConfigType(selectedConfig.config_type) ?? 'routed')
      : 'routed';
  };

  const importAccessForParser = (
    parser: RepoParserView,
    configId: string | null = null,
    ingestionMethod = ingestionMethodForConfig(configId),
  ): ActionAccess =>
    parserImportAccess(
      hasPermission,
      [
        {
          kind: parser.raw.kind,
          ingestionMethod,
          dispatchSourceConfigId: configId,
        },
      ],
      sourceConfigTypes,
    );

  const visibleSelectedConfigId = configInventoryAccess.allowed ? selectedConfigId : null;
  const selectedImportAccess = selectedParser
    ? importAccessForParser(selectedParser, visibleSelectedConfigId)
    : parserImportAccess(hasPermission, [], sourceConfigTypes);

  const getParserActionAccess = (parser: RepoParserView): ActionAccess => {
    if (parser.status === 'IMPORTED') return viewLogSourceAccess;
    if (parser.status === 'DRIFT') return diffAccess;
    if (parser.status === 'UPDATED') return updateAndDeployAccess;
    if (parser.status === 'DELETED') return previewAccess;
    return importAccessForParser(parser);
  };

  const bulkImportAccess = parserImportAccess(
    hasPermission,
    selectedRawParsers.map((parser) => ({
      kind: parser.kind,
      ingestionMethod: 'routed',
    })),
    sourceConfigTypes,
  );

  const accessForBatchItems = (
    items: {
      path: string;
      ingestion_method?: string;
      dispatch_source_config_id?: string | null;
    }[],
  ): ActionAccess =>
    parserImportAccess(
      hasPermission,
      items.flatMap((item) => {
        const parser = parsersData.find((candidate) => candidate.file_path === item.path);
        if (!parser) return [];
        return [
          {
            kind: parser.kind,
            ingestionMethod: item.ingestion_method,
            dispatchSourceConfigId: item.dispatch_source_config_id,
          },
        ];
      }),
      sourceConfigTypes,
    );

  const showDeniedAction = (title: string, access: ActionAccess) => {
    toast({
      title,
      description: access.reason ?? 'This action is not available.',
      variant: 'destructive',
    });
  };

  // ----------------------------------------------------------------
  // Preview state — reset when a different parser is selected
  // ----------------------------------------------------------------

  useEffect(() => {
    setSourceTypeInput('');
    if (!selectedParser) {
      setImportPreview(null);
      return;
    }
    setImportMode(selectedParser.importMode === 'forked' ? 'forked' : 'linked');
    setImportPreview(null);
    if (deployedConfigs.length > 0 && !selectedConfigId) {
      setSelectedConfigId(deployedConfigs[0].id);
    }
  }, [selectedParserId]); // eslint-disable-line react-hooks/exhaustive-deps

  // Lazy-load preview metadata the first time the user wants to import this row.
  const previewMutation = useMutation({
    mutationFn: ({ repoId, path }: { repoId: string; path: string }) =>
      api.parserRepositories.previewImport(repoId, path),
    onSuccess: (preview) => {
      setImportPreview(preview);
      // Default the source-type input from the proposed name; user can override.
      setSourceTypeInput((prev) => prev || preview.repository_parser.name || '');
    },
    onError: (err: Error) => {
      toast({ title: 'Preview failed', description: err.message, variant: 'destructive' });
    },
  });

  // Fetch preview when the Import tab is opened or the user clicks Import.
  // We trigger preview on selection so the metadata is ready by the time the
  // user opens the Import tab — saves a click. Cheap on the backend.
  useEffect(() => {
    if (!activeRepoId || !selectedParser) return;
    if (selectedParser.status === 'IMPORTED' || selectedParser.status === 'DELETED') return;
    if (!previewAccess.allowed) return;
    previewMutation.mutate({ repoId: activeRepoId, path: selectedParser.raw.file_path });
  }, [selectedParserId, activeRepoId]); // eslint-disable-line react-hooks/exhaustive-deps

  // ----------------------------------------------------------------
  // Mutations
  // ----------------------------------------------------------------

  const syncMutation = useMutation({
    mutationFn: (id: string) => api.parserRepositories.syncRepository(id),
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['parser-repositories'] });
      toast({ title: 'Sync started', description: result.message });
    },
    onError: (err: Error) => {
      toast({ title: 'Sync failed to start', description: err.message, variant: 'destructive' });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.parserRepositories.deleteRepository(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['parser-repositories'] });
      const wasActive = deleteRepoId === activeRepoId;
      setDeleteRepoId(null);
      if (wasActive) setActiveRepoId(null);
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

  const importMutation = useMutation({
    mutationFn: async ({
      repoId,
      path,
      configId,
      sourceType,
      mode,
    }: {
      repoId: string;
      path: string;
      configId: string | null;
      sourceType: string;
      mode: 'linked' | 'forked';
    }) => {
      const selectedConfig = deployedConfigs.find((c) => c.id === configId);
      const ingestionMethod = selectedConfig
        ? (ingestionMethodForConfigType(selectedConfig.config_type) ?? 'routed')
        : 'routed';

      const result = await api.parserRepositories.importParser(repoId, path, {
        import_type: mode,
        source_type: sourceType || undefined,
        ingestion_method: ingestionMethod,
        // NAN-928: ship the picker's selection so the backend can wire the
        // generator to the user's source-config route (Kafka/S3/GCP).
        dispatch_source_config_id: configId ?? null,
      });

      // NAN-1270: the routing rule (source_type -> target) is now created
      // server-side in import_parser, so single, batch, and raw-API imports all
      // wire the source-config route identically. (Previously only this single-
      // import path created it, so batch-imported parsers got no source config.)

      return result;
    },
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['parser-repository-parsers', activeRepoId] });
      queryClient.invalidateQueries({ queryKey: ['parser-upstream-updates', activeRepoId] });
      queryClient.invalidateQueries({ queryKey: ['log-sources'] });
      setSelectedParserId(null);
      setImportPreview(null);
      navigate(`/ingestion/log-sources/${result.log_source_id}`);
    },
    onError: (err: Error) => {
      toast({ title: 'Import failed', description: err.message, variant: 'destructive' });
    },
  });

  const updateAndDeployAllMutation = useMutation({
    mutationFn: async () => {
      if (!activeRepoId) throw new Error('No active repository');
      setUpdateDeployProgress('Applying updates…');
      const result = await api.parserRepositories.applyAllUpstreamUpdates(activeRepoId);

      const toPublish = result.results.filter((r) => r.updated);
      if (toPublish.length > 0) {
        setUpdateDeployProgress(
          `Publishing ${toPublish.length} source${toPublish.length !== 1 ? 's' : ''}…`,
        );
        // Publish (not deploy): publish creates a new active version from the
        // working copy AND deploys. Plain deploy reads from the active version,
        // so it would push the unchanged v1 VRL and leave the working copy diverged.
        const publishResults = await Promise.allSettled(
          toPublish.map((r) => api.publishLogSource(r.log_source_id)),
        );
        // Backend returns 200 with success=false on VRL validation failures,
        // so allSettled status alone undercounts failures.
        const deployed = publishResults.filter(
          (r) => r.status === 'fulfilled' && r.value.success === true,
        ).length;
        const deployFailed = toPublish.length - deployed;
        return { ...result, deployed, deployFailed };
      }
      return { ...result, deployed: 0, deployFailed: 0 };
    },
    onSuccess: (result) => {
      setUpdateDeployProgress(null);
      queryClient.invalidateQueries({ queryKey: ['parser-upstream-updates'] });
      queryClient.invalidateQueries({ queryKey: ['parser-repository-parsers', activeRepoId] });
      queryClient.invalidateQueries({ queryKey: ['log-sources'] });
      const parts: string[] = [];
      if (result.updated > 0) parts.push(`${result.updated} updated`);
      if (result.deployed > 0) parts.push(`${result.deployed} deployed`);
      if (result.failed > 0) parts.push(`${result.failed} failed to update`);
      if (result.deployFailed > 0) parts.push(`${result.deployFailed} failed to deploy`);
      toast({
        title: 'Update & deploy complete',
        description: parts.join(', ') || 'No updates pending.',
        variant: result.failed > 0 || result.deployFailed > 0 ? 'destructive' : 'default',
      });
    },
    onError: (err: Error) => {
      setUpdateDeployProgress(null);
      toast({ title: 'Update & deploy failed', description: err.message, variant: 'destructive' });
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
      setSelected(
        new Set(
          filtered
            .filter((p) => p.status !== 'DELETED' && p.status !== 'IMPORTED')
            .map((p) => p.id),
        ),
      );
    } else {
      setSelected(new Set());
    }
  };

  const handleRowAction = (parser: RepoParserView) => {
    const access = getParserActionAccess(parser);
    if (!access.allowed) {
      showDeniedAction('Action unavailable', access);
      return;
    }

    if (parser.status === 'IMPORTED') {
      const id = parser.raw.linked_log_source_id;
      if (id) navigate(`/ingestion/log-sources/${id}`);
      return;
    }
    if (parser.status === 'DRIFT' && parser.raw.linked_log_source_id) {
      setDiffModalLogSourceId(parser.raw.linked_log_source_id);
      return;
    }
    if (parser.status === 'UPDATED' && parser.raw.linked_log_source_id) {
      // Apply + publish: applyUpstreamUpdate writes to the working copy only.
      // Without publish, the source ends up showing an "Unpublished changes"
      // banner and Vector keeps parsing with the old VRL.
      const logSourceId = parser.raw.linked_log_source_id;
      api.parserRepositories
        .applyUpstreamUpdate(logSourceId)
        .then(() => api.publishLogSource(logSourceId))
        .then((res) => {
          // Publish returns 200 with success=false on validation failures.
          if (!res.success) {
            throw new Error(res.message || 'Publish failed');
          }
          queryClient.invalidateQueries({ queryKey: ['parser-upstream-updates', activeRepoId] });
          queryClient.invalidateQueries({ queryKey: ['parser-repository-parsers', activeRepoId] });
          queryClient.invalidateQueries({ queryKey: ['log-sources'] });
          toast({ title: 'Updated & deployed' });
        })
        .catch((err: Error) => {
          toast({ title: 'Update failed', description: err.message, variant: 'destructive' });
        });
      return;
    }
    // AVAILABLE → open the preview pane and select the row.
    setSelectedParserId(parser.id);
  };

  const handleImport = () => {
    if (!activeRepoId || !selectedParser) return;
    if (!selectedImportAccess.allowed) {
      showDeniedAction('Import unavailable', selectedImportAccess);
      return;
    }
    // NAN-1149: enrichment parsers route by enrich_source into target_table —
    // they have no source-type routing rule and no dispatch config. Force both
    // to empty so the mutation skips routing-rule creation and dispatch wiring,
    // regardless of any stale auto-selected config.
    const isEnrichment = selectedParser.raw.kind === 'enrichment';
    importMutation.mutate({
      repoId: activeRepoId,
      path: selectedParser.raw.file_path,
      configId: isEnrichment ? null : visibleSelectedConfigId,
      sourceType: isEnrichment ? '' : sourceTypeInput,
      mode: importMode,
    });
  };

  // ----------------------------------------------------------------
  // Render
  // ----------------------------------------------------------------

  const isPageLoading = reposLoading && repositories.length === 0;
  const showPreview = !!selectedParser;
  const upstreamCount = upstreamData?.updates.length ?? 0;

  const importBundleSlot = airGap ? (
    <ImportBundleButton noun="parsers" onUpload={importParserBundle} onSynced={refetchCatalog} />
  ) : undefined;
  const hasActiveFilters = activeCat !== 'all' || selectedSourceTypes.size > 0 || !!query;
  const clearAllFilters = () => {
    setActiveCat('all');
    setSelectedSourceTypes(new Set());
    setQuery('');
  };

  if (legacyForgeRedirect) {
    return <Navigate to={legacyForgeRedirect} replace />;
  }

  if (isPageLoading) {
    return (
      <div className="w-full px-6 pt-5 pb-6 text-[12px] text-muted-foreground">
        Loading repositories…
      </div>
    );
  }

  // Empty state: first run with no repos.
  if (!activeRepo) {
    return (
      <TooltipProvider>
        <div className="w-full px-6 pt-5 pb-6">
          <ReposHeader
            airgapSlot={importBundleSlot}
            description={airGap ? 'Offline: signed bundles only.' : undefined}
          />
          {reposIsError ? (
            <LoadError
              testId="parser-repos-error"
              title="Failed to load parser repositories"
              error={reposError}
              onRetry={() => void refetchRepos()}
            />
          ) : (
            <div className="mt-8 flex flex-col items-start gap-1.5">
              <h2 className="text-[12.5px] font-semibold text-foreground">
                {airGap ? 'No parsers synced yet' : 'Parser catalog syncing…'}
              </h2>
              {airGap ? (
                <p className="text-[12px] text-muted-foreground">
                  Import a signed parser bundle (<code className="font-mono text-foreground">.tar.gz</code>).
                </p>
              ) : (
                <p className="text-[12px] text-muted-foreground">
                  Official <span className="font-mono text-foreground">nano</span> parser catalogs sync
                  automatically through <span className="font-mono text-foreground">app.nano.rs</span>, usually
                  under a minute on first boot.
                </p>
              )}
            </div>
          )}
        </div>
      </TooltipProvider>
    );
  }

  return (
    <TooltipProvider>
      <div className="w-full px-6 pt-5 pb-6">
        <ReposHeader airgapSlot={importBundleSlot} />

        <ParserRepoSidebar
              repos={repoViews}
              activeRepoId={activeRepoId}
              onActivate={(id) => {
                setActiveRepoId(id);
                setSelectedParserId(null);
                setSelected(new Set());
              }}
              onSyncNow={(id) => syncMutation.mutate(id)}
              onOpenHistory={(id) => {
                setActiveRepoId(id);
                setHistoryOpen(true);
              }}
              onDelete={(id) => setDeleteRepoId(id)}
              syncingId={syncMutation.isPending ? (syncMutation.variables as string) : null}
              canSync={canSyncRepos && !airGap}
              canDelete={canManageRepos}
              airGap={airGap}
            />

            <div className="mt-5 flex flex-wrap items-center gap-x-3 gap-y-2">
              <FilterTabs
                aria-label="Parser status"
                value={activeCat}
                onValueChange={setActiveCat}
                options={categories.map((c) => ({ value: c.id, label: c.label, count: c.count }))}
              />
              <div className="flex min-w-[260px] flex-1 flex-wrap items-center justify-end gap-2">
                <Input
                  type="search"
                  aria-label="Search parsers"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search parsers, vendors, source types…"
                  className="h-8 w-[280px] text-[12px]"
                />
                <SourceTypeFilterMenu
                  sourceCounts={sourceCounts}
                  selectedSourceTypes={selectedSourceTypes}
                  onSourceTypesChange={setSelectedSourceTypes}
                  triggerClassName="text-[12px]"
                />
                {hasActiveFilters && (
                  <Button type="button" variant="ghost" size="sm" className="h-8 text-[12px]" onClick={clearAllFilters}>
                    Clear filters
                  </Button>
                )}
              </div>
            </div>

            {selectedRawParsers.length > 0 && (
              <ReposBulkBar
                selectedCount={selectedRawParsers.length}
                totalShown={filtered.length}
                onBulkImport={() => setBulkOpen(true)}
                onBulkClear={() => setSelected(new Set())}
                bulkImportAccess={bulkImportAccess}
              />
            )}
            {upstreamCount > 0 && activeCat !== 'updated' && (
              <UpstreamBanner
                count={upstreamCount}
                expanded={showUpstreamList}
                onToggleExpanded={() => setShowUpstreamList((v) => !v)}
                onUpdateAll={() => updateAndDeployAllMutation.mutate()}
                onReview={() => setActiveCat('updated')}
                running={updateAndDeployAllMutation.isPending}
                progress={updateDeployProgress}
                updateAccess={updateAndDeployAccess}
              />
            )}
            {showUpstreamList && upstreamData && upstreamData.updates.length > 0 && (
              <UpstreamList
                updates={upstreamData.updates}
                onViewDiff={(id) => setDiffModalLogSourceId(id)}
                diffAccess={diffAccess}
              />
            )}

            <div className="mt-3 flex flex-col items-start gap-6 lg:flex-row">
              <div className="w-full min-w-0 flex-1">
                {parsersLoading ? (
                  <div className="space-y-3 pt-2" role="status" aria-label="Loading parsers">
                    {Array.from({ length: 6 }, (_, i) => (
                      <Skeleton key={i} className="h-9 w-full" />
                    ))}
                  </div>
                ) : parsersIsError ? (
                  <LoadError
                    testId="parser-repo-parsers-error"
                    title="Failed to load parsers for this repository"
                    error={parsersError}
                    onRetry={() => void refetchParsers()}
                  />
                ) : (
                  <ReposTable
                    parsers={filtered}
                    selected={new Set(selectedRawParsers.map((parser) => parser.id))}
                    selectedParserId={selectedParserId}
                    onToggleSelect={toggleSelect}
                    onToggleSelectAll={toggleSelectAll}
                    onSelectParser={setSelectedParserId}
                    onAction={handleRowAction}
                    getActionAccess={getParserActionAccess}
                    activeCat={activeCat}
                  />
                )}
              </div>

              {showPreview && selectedParser && (
                <ParserRepoPreview
                  parser={selectedParser}
                  preview={importPreview}
                  previewLoading={previewMutation.isPending}
                  importMode={importMode}
                  onChangeImportMode={setImportMode}
                  selectedConfigId={visibleSelectedConfigId}
                  onChangeConfigId={setSelectedConfigId}
                  sourceTypeInput={sourceTypeInput}
                  onChangeSourceType={setSourceTypeInput}
                  configs={deployedConfigs}
                  importing={importMutation.isPending}
                  onImport={handleImport}
                  onClose={() => setSelectedParserId(null)}
                  onViewDiff={(id) => setDiffModalLogSourceId(id)}
                  onOpenLogSource={(id) => navigate(`/ingestion/log-sources/${id}`)}
                  importAccess={selectedImportAccess}
                  diffAccess={diffAccess}
                  openLogSourceAccess={viewLogSourceAccess}
                />
              )}
            </div>

        <SyncHistoryDrawer
          open={historyOpen}
          onClose={() => setHistoryOpen(false)}
          repo={activeRepo}
          syncing={syncMutation.isPending && syncMutation.variables === activeRepo.id}
          canSync={canSyncRepos && !airGap}
          onSyncNow={(id) => syncMutation.mutate(id)}
        />

        <BatchImportParsersModal
          repositoryId={activeRepoId ?? ''}
          parsers={selectedRawParsers}
          open={bulkOpen}
          onOpenChange={setBulkOpen}
          onSuccess={() => {
            setBulkOpen(false);
            setSelected(new Set());
            queryClient.invalidateQueries({ queryKey: ['parser-repository-parsers', activeRepoId] });
            queryClient.invalidateQueries({ queryKey: ['log-sources'] });
          }}
          getImportAccess={accessForBatchItems}
        />

        {diffModalLogSourceId && (
          <ParserUpstreamDiffModal
            logSourceId={diffModalLogSourceId}
            open={!!diffModalLogSourceId}
            onOpenChange={(open) => {
              if (!open) setDiffModalLogSourceId(null);
            }}
            diffAccess={diffAccess}
            dismissAccess={dismissAccess}
            applyAccess={applyAccess}
            deployAccess={deployAccess}
          />
        )}

        <ConfirmDialog
          open={!!deleteRepoId}
          onOpenChange={() => setDeleteRepoId(null)}
          variant="danger"
          title="Remove repository"
          description="Removes the repository and its cached parsers. Imported log sources keep running but stop tracking upstream."
          confirmLabel="Remove"
          onConfirm={() => deleteRepoId && deleteMutation.mutate(deleteRepoId)}
        />
      </div>
    </TooltipProvider>
  );
}

function LoadError({
  testId,
  title,
  error,
  onRetry,
}: {
  testId: string;
  title: string;
  error: unknown;
  onRetry: () => void;
}) {
  return (
    <Notice
      role="alert"
      tone="danger"
      title={title}
      data-testid={testId}
      className="mt-5"
      actions={
        <Button type="button" variant="outline" size="sm" className="h-8 text-[12px]" onClick={onRetry}>
          Retry
        </Button>
      }
    >
      {error instanceof Error ? error.message : 'An unexpected error occurred.'}
    </Notice>
  );
}

// ------------------------------------------------------------------
// Upstream-update banner + expandable list (preserves legacy behavior)
// ------------------------------------------------------------------

function UpstreamBanner({
  count,
  expanded,
  onToggleExpanded,
  onUpdateAll,
  onReview,
  running,
  progress,
  updateAccess,
}: {
  count: number;
  expanded: boolean;
  onToggleExpanded: () => void;
  onUpdateAll: () => void;
  onReview: () => void;
  running: boolean;
  progress: string | null;
  updateAccess: ActionAccess;
}) {
  return (
    <Notice
      tone="warning"
      className="mt-3 items-center"
      icon={<AlertTriangle className="h-3.5 w-3.5" strokeWidth={1.5} />}
      actions={
        <PermissionAction access={updateAccess}>
          <Button
            type="button"
            size="sm"
            className="h-8 gap-1.5 text-[12px]"
            onClick={onUpdateAll}
            disabled={running || !updateAccess.allowed}
          >
            {running ? (
              <>
                <LoadingIcon variant="parse" className="h-3.5 w-3.5" strokeWidth={1.5} />
                {progress ?? 'Working…'}
              </>
            ) : (
              <>
                <Rocket className="h-3.5 w-3.5" strokeWidth={1.5} />
                Update & Deploy All
              </>
            )}
          </Button>
        </PermissionAction>
      }
    >
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <span>
          <span className="font-medium tabular-nums">{count}</span> imported{' '}
          {count === 1 ? 'parser has' : 'parsers have'} upstream updates
        </span>
        <button
          type="button"
          onClick={onToggleExpanded}
          aria-expanded={expanded}
          className="inline-flex items-center gap-1 font-medium text-warning hover:underline"
        >
          {expanded ? 'Hide' : 'Review'}
          <ChevronDown
            className={cn('h-3.5 w-3.5 transition-transform', expanded && 'rotate-180')}
            strokeWidth={1.5}
          />
        </button>
        <button
          type="button"
          onClick={onReview}
          className="inline-flex items-center gap-1 font-medium text-warning hover:underline"
        >
          Filter <ArrowUpRight className="h-3.5 w-3.5" strokeWidth={1.5} />
        </button>
      </div>
    </Notice>
  );
}

function UpstreamList({
  updates,
  onViewDiff,
  diffAccess,
}: {
  updates: NonNullable<Awaited<ReturnType<typeof api.parserRepositories.getUpstreamUpdates>>>['updates'];
  onViewDiff: (logSourceId: string) => void;
  diffAccess: ActionAccess;
}) {
  return (
    <div className="mt-2 max-h-[260px] divide-y divide-border/60 overflow-y-auto border-b border-border">
      {updates.map((u) => (
        <div
          key={u.log_source_id}
          className="flex items-center gap-4 py-2"
        >
          <div className="min-w-0">
            <div className="text-[12.5px] font-medium truncate">
              {u.display_name || u.file_path.split('/').pop()}
            </div>
            <div className="text-[11.5px] text-muted-foreground font-mono truncate">{u.file_path}</div>
          </div>
          <span className="shrink-0 text-[11.5px] text-muted-foreground">
            {u.import_type}
          </span>
          <PermissionAction access={diffAccess}>
            <button
              type="button"
              onClick={() => onViewDiff(u.log_source_id)}
              disabled={!diffAccess.allowed}
              className="h-7 shrink-0 px-2.5 rounded-md border border-border hover:bg-muted text-[11.5px] text-foreground inline-flex items-center gap-1 disabled:opacity-60 disabled:cursor-not-allowed"
            >
              <Eye className="h-3.5 w-3.5" strokeWidth={1.5} />
              View diff
            </button>
          </PermissionAction>
        </div>
      ))}
    </div>
  );
}

export default ParserRepositories;
