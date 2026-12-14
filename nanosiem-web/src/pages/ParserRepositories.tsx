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
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { contentBranchFor } from '@/lib/schema-fields';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useSyncCompleteEffect } from '@/hooks/use-sync-complete';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ArrowUpRight, ChevronDown, Eye, Hammer, Rocket } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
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
  CreateParserRepositoryRequest,
  ParserImportPreview,
  ParserRepository,
} from '@/lib/api/parser-repositories';
import type { SourceConfiguration } from '@/lib/api/types';
import { ParserUpstreamDiffModal } from '@/components/repositories/ParserUpstreamDiffModal';
import { BatchImportParsersModal } from '@/components/parser-repositories/BatchImportParsersModal';
import { ParserRepoSidebar } from '@/components/parser-repositories/ParserRepoSidebar';
import { RepositoryFilters } from '@/components/repositories/RepositoryFilters';
import { filterRepositoryItems, sourceTypeCounts, type ImportStatusFilter } from '@/components/repositories/repository-filters';
import {
  FilterRow,
  ReposHeader,
  ReposTable,
  ReposToolbar,
} from '@/components/parser-repositories/ParserReposTable';
import { ParserRepoPreview } from '@/components/parser-repositories/ParserRepoPreview';
import { OcsfForgePanel } from '@/components/parser/OcsfForgePanel';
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
import { Term } from '@/components/ui/term';
import { ingestionMethodForConfigType } from '@/lib/log-source-transports';

// NAN-6036: the config_type -> ingestion_method table lives in
// lib/log-source-transports so the Add source wizard uses the same one.

export function ParserRepositories() {
  useDocumentTitle('Parser Repositories');
  const { toast } = useToast();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const queryClient = useQueryClient();
  const { hasPermission } = useAuth();
  const canViewForge = hasPermission('parsers:view');
  const canManageRepos = hasPermission('parser_repositories:manage');
  const canSyncRepos = hasPermission('parser_repositories:sync');
  // Surface OCSF Forge (OCSF 1.10.0) as the default primary parser surface ONLY
  // when the user has `parsers:view`; otherwise default to the Git parser
  // catalog so `parser_repositories:view`-only users never hit an immediate 403.
  const requestedView = searchParams.get('view');
  const activeView: 'forge' | 'catalog' =
    requestedView === 'catalog' || !canViewForge ? 'catalog' : 'forge';
  const setActiveView = (next: 'forge' | 'catalog') => {
    if (next === 'forge' && !canViewForge) return;
    if (next === 'catalog') {
      setSearchParams({ view: 'catalog' }, { replace: true });
    } else {
      setSearchParams({}, { replace: true });
    }
  };
  const viewToggle = (
    <div
      role="tablist"
      aria-label="Parsers view"
      className="inline-flex items-center rounded-md border border-border bg-background overflow-hidden ml-1"
      data-testid="parsers-view-toggle"
    >
      <button
        type="button"
        role="tab"
        aria-selected={activeView === 'forge'}
        disabled={!canViewForge}
        title={!canViewForge ? 'Requires parsers:view permission' : undefined}
        onClick={() => setActiveView('forge')}
        className={cn(
          'h-[24px] px-2.5 text-[11px] font-medium inline-flex items-center gap-1',
          !canViewForge
            ? 'text-muted-foreground/50 cursor-not-allowed'
            : activeView === 'forge'
              ? 'bg-primary/15 text-foreground'
              : 'text-muted-foreground hover:text-foreground',
        )}
      >
        <Hammer className="w-3 h-3" strokeWidth={1.5} />
        OCSF Forge
      </button>
      <button
        type="button"
        role="tab"
        aria-selected={activeView === 'catalog'}
        onClick={() => setActiveView('catalog')}
        className={cn(
          'h-[24px] px-2.5 text-[11px] font-medium border-l border-border',
          activeView === 'catalog'
            ? 'bg-primary/15 text-foreground'
            : 'text-muted-foreground hover:text-foreground',
        )}
      >
        Catalog
      </button>
    </div>
  );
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
  const [importStatus, setImportStatus] = useState<ImportStatusFilter>('all');
  const [selectedSourceTypes, setSelectedSourceTypes] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [selectedParserId, setSelectedParserId] = useState<string | null>(null);

  useEffect(() => {
    setActiveCat('all');
    setQuery('');
    setImportStatus('all');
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
    importStatus,
    selectedSourceTypes,
    sourceTypes: (parser) => [parser.sourceType],
    searchText: (parser) => [parser.name, parser.desc, parser.sourceType, parser.vendor ?? '', parser.product ?? '', parser.category ?? ''].join(' '),
    inCategory: (parser) => activeCat === 'all' || parser.status.toLowerCase() === activeCat,
  }), [parserViews, activeCat, query, importStatus, selectedSourceTypes]);

  const sourceCounts = useMemo(() => sourceTypeCounts(parserViews, (parser) => [parser.sourceType]), [parserViews]);
  const importedCount = parserViews.filter((parser) => parser.raw.is_imported).length;

  const selectedParser = parserViews.find((p) => p.id === selectedParserId) ?? null;

  usePivtPage({
    icon: 'GitBranch',
    getContext: () => ({
      pageKey: 'parser-repositories',
      title: activeView === 'forge' ? 'OCSF Parser Forge' : activeRepo ? `Parser Repo · ${activeRepo.name}` : 'Parser Repositories',
      entity: selectedParser ? { kind: 'repo_parser', id: selectedParser.id, name: selectedParser.name } : undefined,
      facts: [
        { label: 'view', value: activeView },
        { label: 'parsers', value: `${filtered.length} of ${parserViews.length} (${importedCount} imported)` },
        ...(activeRepo ? [{ label: 'repo', value: `${activeRepo.name} · ${activeRepo.raw.last_sync_status ?? 'idle'}` }] : []),
        ...(selectedParser ? [{ label: 'selected', value: `${selectedParser.name} (${selectedParser.sourceType})` }] : []),
      ],
      data: {
        active_view: activeView,
        active_repo: activeRepo
          ? {
              id: activeRepo.id,
              name: activeRepo.name,
              last_sync_status: activeRepo.raw.last_sync_status ?? null,
              last_sync_error: activeRepo.raw.last_sync_error ?? null,
              upstream_updates: upstreamData?.updates?.length ?? 0,
            }
          : null,
        filters: { category: activeCat, import_status: importStatus, query: query || null },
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

  const schemaMap = useSchemaFieldMap();
  const createMutation = useMutation({
    mutationFn: (req: CreateParserRepositoryRequest) =>
      api.parserRepositories.createRepository(req),
    onSuccess: (repo: ParserRepository) => {
      queryClient.invalidateQueries({ queryKey: ['parser-repositories'] });
      setActiveRepoId(repo.id);
      toast({ title: `${repo.name} added. Syncing…` });
      // Kick off the first sync immediately so the parser list populates.
      if (canSyncRepos && !airGap) {
        api.parserRepositories
          .syncRepository(repo.id)
          .then(() => queryClient.invalidateQueries({ queryKey: ['parser-repositories'] }))
          .catch((err: unknown) => {
            toast({
              title: 'Initial sync failed to start',
              description: err instanceof Error ? err.message : String(err),
              variant: 'destructive',
            });
          });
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

  if (isPageLoading) {
    return (
      <div className="flex items-center justify-center py-16 text-muted-foreground text-[12px]">
        Loading repositories…
      </div>
    );
  }

  // Empty state — first-run with no repos (still exposes OCSF Forge tab!).
  if (!activeRepo) {
    return (
      <TooltipProvider>
        <div className="-m-3 flex h-[calc(100%+1.5rem)] min-h-0 flex-col overflow-hidden [contain:layout]">
          <div className="border-b border-border bg-card/30 px-5 py-3.5 flex items-center gap-4">
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2.5 flex-wrap">
                <div className="text-[16.5px] font-semibold tracking-[-0.01em] text-foreground">
                  <Term id="parser-repository">Parser repositories</Term>
                </div>
                {viewToggle}
              </div>
              {airGap && (
                <div className="text-[10.5px] font-mono text-muted-foreground mt-0.5">offline · signed bundles only</div>
              )}
            </div>
            {airGap && (
              <ImportBundleButton
                noun="parsers"
                onUpload={importParserBundle}
                onSynced={refetchCatalog}
              />
            )}
          </div>
          {activeView === 'forge' ? (
            <OcsfForgePanel />
          ) : reposIsError ? (
            <div className="flex-1 flex items-center justify-center p-8 text-center">
              <div
                role="alert"
                data-testid="parser-repos-error"
                className="max-w-md rounded-md border border-destructive/40 bg-destructive/[0.06] px-5 py-4 space-y-2.5"
              >
                <div className="text-[13px] font-medium text-destructive">
                  Failed to load parser repositories
                </div>
                <div className="text-[11.5px] text-muted-foreground">
                  {reposError instanceof Error ? reposError.message : 'An unexpected error occurred.'}
                </div>
                <button
                  type="button"
                  onClick={() => void refetchRepos()}
                  className="h-[28px] px-3 rounded-md border border-border bg-card hover:bg-muted text-[11.5px] font-medium text-foreground"
                >
                  Retry
                </button>
              </div>
            </div>
          ) : (
          <div className="flex-1 flex items-center justify-center p-8 text-center">
            <div className="max-w-md">
              <div className="text-[14px] font-medium text-foreground mb-2">
                {airGap ? 'No parsers synced yet' : 'No repositories connected'}
              </div>
              {airGap ? (
                <>
                  <div className="text-[12px] text-muted-foreground leading-relaxed mb-4">
                    Import a signed parser bundle (<code className="font-mono text-foreground/80">.tar.gz</code>).
                  </div>
                  <div className="flex items-center justify-center">
                    <ImportBundleButton
                      noun="parsers"
                      onUpload={importParserBundle}
                      onSynced={refetchCatalog}
                    />
                  </div>
                </>
              ) : (
                <>
                  <div className="text-[12px] text-muted-foreground leading-relaxed mb-4">
                    Official library: <code className="font-mono text-foreground/80">nano-rs/parsers</code>
                  </div>
                  {canManageRepos ? (
                    <button
                      type="button"
                      onClick={() =>
                        createMutation.mutate({
                          name: 'nano parsers',
                          url: 'https://github.com/nano-rs/parsers',
                          description: 'Official nano parsers for common log sources',
                          // NAN-4903: OCSF installs follow `main`; UDM installs
                          // stay on the frozen `legacy/clickhouse` channel.
                          branch: contentBranchFor(schemaMap.profile),
                          parsers_path: 'parsers/',
                          // NAN-4940: the first-party catalogs follow upstream hourly.
                          auto_sync_enabled: true,
                          sync_interval_hours: 1,
                        })
                      }
                      disabled={createMutation.isPending || !schemaMap.ready}
                      className="h-[28px] px-3 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 text-[11.5px] font-medium disabled:opacity-60 disabled:cursor-not-allowed"
                    >
                      {createMutation.isPending ? 'Adding…' : 'Add nano parsers'}
                    </button>
                  ) : (
                    <div className="text-[11px] font-mono text-muted-foreground">
                      Requires parser_repositories:manage to connect repositories.
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
          )}
        </div>
      </TooltipProvider>
    );
  }

  return (
    <TooltipProvider>
      <div className="-m-3 flex h-[calc(100%+1.5rem)] min-h-0 flex-col overflow-hidden [contain:layout]">
        <ReposHeader
          repo={activeRepo}
          onSyncNow={() => syncMutation.mutate(activeRepo.id)}
          onOpenHistory={() => setHistoryOpen(true)}
          canSync={canSyncRepos && !airGap}
          syncing={
            (syncMutation.isPending && syncMutation.variables === activeRepo.id) ||
            activeRepo.raw.last_sync_status === 'syncing'
          }
          viewToggleSlot={viewToggle}
          airgapSlot={
            airGap ? (
              <ImportBundleButton
                noun="parsers"
                onUpload={importParserBundle}
                onSynced={refetchCatalog}
              />
            ) : undefined
          }
        />

        {activeView === 'forge' ? (
          <OcsfForgePanel />
        ) : (
        <div
          className="flex-1 min-h-0 grid"
          style={{
            gridTemplateColumns: showPreview ? '240px 1fr 440px' : '240px 1fr',
          }}
        >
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

          <div className="flex flex-col min-h-0 min-w-0">
            <ReposToolbar
              selectedCount={selectedRawParsers.length}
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
              importCounts={{ all: parserViews.length, imported: importedCount, notImported: parserViews.length - importedCount }}
              sourceCounts={sourceCounts}
              selectedSourceTypes={selectedSourceTypes}
              onSourceTypesChange={setSelectedSourceTypes}
              hasFilters={activeCat !== 'all' || importStatus !== 'all' || selectedSourceTypes.size > 0 || !!query}
              onClear={() => { setActiveCat('all'); setImportStatus('all'); setSelectedSourceTypes(new Set()); setQuery(''); }}
            />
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
            {parsersLoading ? (
              <div className="flex-1 flex items-center justify-center text-[12px] text-muted-foreground">
                Loading parsers…
              </div>
            ) : parsersIsError ? (
              <div className="flex-1 flex items-center justify-center p-6 text-center">
                <div
                  role="alert"
                  data-testid="parser-repo-parsers-error"
                  className="max-w-md rounded-md border border-destructive/40 bg-destructive/[0.06] px-4 py-3 space-y-2"
                >
                  <div className="text-[12.5px] font-medium text-destructive">
                    Failed to load parsers for this repository
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    {parsersError instanceof Error ? parsersError.message : 'An unexpected error occurred.'}
                  </div>
                  <button
                    type="button"
                    onClick={() => void refetchParsers()}
                    className="h-[26px] px-2.5 rounded-md border border-border bg-card hover:bg-muted text-[11px] font-medium text-foreground"
                  >
                    Retry
                  </button>
                </div>
              </div>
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
        )}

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
    <div className="border-b border-warning/30 bg-warning/5 px-3.5 py-2 flex items-center gap-2">
      <AlertTriangle className="w-[12px] h-[12px] text-warning shrink-0" strokeWidth={2} />
      <span className="text-[11.5px] text-warning font-medium">
        <span className="font-mono tabular-nums">{count}</span> imported{' '}
        {count === 1 ? 'parser has' : 'parsers have'} upstream updates
      </span>
      <button
        type="button"
        onClick={onToggleExpanded}
        className="text-[10.5px] text-warning/80 font-mono hover:text-warning flex items-center gap-1 ml-2"
      >
        {expanded ? 'Hide' : 'Review'}
        <ChevronDown
          className={`w-[10px] h-[10px] transition-transform ${expanded ? 'rotate-180' : ''}`}
          strokeWidth={1.5}
        />
      </button>
      <button
        type="button"
        onClick={onReview}
        className="text-[10.5px] text-warning/80 font-mono hover:text-warning flex items-center gap-1 ml-1"
      >
        Filter <ArrowUpRight className="w-[10px] h-[10px]" strokeWidth={1.5} />
      </button>
      <span className="flex-1" />
      <PermissionAction access={updateAccess}>
        <button
          type="button"
          onClick={onUpdateAll}
          disabled={running || !updateAccess.allowed}
          className={cn(
            'h-[26px] px-2.5 rounded-md text-[11.5px] font-medium flex items-center gap-1.5 disabled:opacity-60 disabled:cursor-not-allowed',
            running
              ? 'bg-primary/60 text-primary-foreground cursor-not-allowed'
              : 'bg-primary text-primary-foreground hover:bg-primary/90',
          )}
        >
          {running ? (
            <>
              <LoadingIcon className="w-[11px] h-[11px]" strokeWidth={1.5} />
              {progress ?? 'Working…'}
            </>
          ) : (
            <>
              <Rocket className="w-[11px] h-[11px]" strokeWidth={1.5} />
              Update & Deploy All
            </>
          )}
        </button>
      </PermissionAction>
    </div>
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
    <div className="border-b border-border bg-card/30 px-3.5 py-2 max-h-[260px] overflow-y-auto space-y-1.5">
      {updates.map((u) => (
        <div
          key={u.log_source_id}
          className="flex items-center justify-between rounded-md border border-border bg-card px-2.5 py-1.5"
        >
          <div className="flex-1 min-w-0">
            <div className="text-[11.5px] font-medium truncate">
              {u.display_name || u.file_path.split('/').pop()}
            </div>
            <div className="text-[10px] text-muted-foreground font-mono truncate">{u.file_path}</div>
          </div>
          <span className="font-mono text-[9px] uppercase tracking-wider text-muted-foreground border border-border rounded px-1 py-px ml-2">
            {u.import_type}
          </span>
          <PermissionAction access={diffAccess}>
            <button
              type="button"
              onClick={() => onViewDiff(u.log_source_id)}
              disabled={!diffAccess.allowed}
              className="ml-2 h-[24px] px-2 rounded-md border border-border bg-card hover:bg-muted text-[10.5px] font-mono text-foreground/70 inline-flex items-center gap-1 disabled:opacity-60 disabled:cursor-not-allowed"
            >
              <Eye className="w-[10px] h-[10px]" strokeWidth={1.5} />
              View diff
            </button>
          </PermissionAction>
        </div>
      ))}
    </div>
  );
}

export default ParserRepositories;
