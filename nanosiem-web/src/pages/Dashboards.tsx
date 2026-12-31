// SPDX-License-Identifier: AGPL-3.0-or-later

import { validateDashboardImportShape } from '@/lib/dashboard-import';
import { useCallback, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  Globe,
  Grid as GridIcon,
  List,
  Lock,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  Upload,
  Users,
  X,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { LoadErrorBanner } from '@/components/ui/load-error-banner';

import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { FilterTabs } from '@/components/ui/filter-tabs';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { PivtIcon } from '@/components/icons/PivtIcon';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import {
  useCreateDashboard,
  useDashboards,
  useDeleteDashboard,
  useImportDashboard,
} from '@/hooks/use-api';
import { useRecentlyViewedDashboards } from '@/hooks/useRecentlyViewedDashboards';
import { useViewPreference } from '@/hooks/use-view-preference';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/contexts/AuthContext';
import { formatRelativeUTC } from '@/lib/date-utils';
import { cn } from '@/lib/utils';
import type {
  CreateDashboardRequest,
  DashboardSummary,
  DashboardVisibility,
} from '@/lib/api';

import { openPivtPanel } from '@/enterprise/components/pivt/commands/router';
import { usePivtPage } from '@/contexts/pivt-page';
import { CreateDashboardDialog } from '@/components/dashboard/CreateDashboardDialog';
import { useCapabilities } from '@/hooks/use-capabilities';
import { WireframePreview, synthesizePreview } from '@/components/dashboard/WireframePreview';

type Density = 'gallery' | 'list';
type FilterTab = 'my' | 'all';

const RECENT_STRIP_HIDDEN_KEY = 'nanosiem:dashboards:recent-hidden';

export function VisibilityIcon({ visibility, className }: { visibility?: DashboardVisibility; className?: string }) {
  switch (visibility) {
    case 'public':
      return <Globe className={cn('text-muted-foreground/75', className)} strokeWidth={1.5} aria-label="Public" />;
    case 'group':
      return <Users className={cn('text-muted-foreground/75', className)} strokeWidth={1.5} aria-label="Shared with groups" />;
    case 'private':
    default:
      return <Lock className={cn('text-muted-foreground/75', className)} strokeWidth={1.5} aria-label="Private" />;
  }
}

interface DashCardProps {
  d: DashboardSummary;
  density: Density;
  onDelete?: () => void;
  canDelete: boolean;
}

function DashCardGallery({ d, onDelete, canDelete }: DashCardProps) {
  const preview = useMemo(() => synthesizePreview(d.id, d.panel_count), [d.id, d.panel_count]);
  return (
    <div data-testid="dashboard-card" data-dashboard-id={d.id} data-dashboard-name={d.name} data-panel-count={d.panel_count} className="group relative flex flex-col gap-2.5 rounded-md border border-border p-3.5 transition-colors hover:bg-card/50">
      <Link to={`/dashboards/${d.id}`} className="flex min-w-0 items-center gap-1.5 pr-6 text-[12.5px] font-semibold text-foreground">
        <span className="truncate">{d.name}</span>
        <span className="shrink-0">
          <VisibilityIcon visibility={d.visibility} className="w-[12px] h-[12px]" />
        </span>
      </Link>
      {canDelete && (
        <div className="absolute top-2.5 right-2.5 opacity-100 md:opacity-0 md:group-hover:opacity-100 focus-within:opacity-100 transition-opacity">
          <DashboardRowMenu onDelete={onDelete} />
        </div>
      )}
      <Link to={`/dashboards/${d.id}`} className="block">
        <WireframePreview spec={preview} height={84} />
      </Link>
      {d.description && (
        <div className="line-clamp-2 text-[11.5px] leading-[1.45] text-muted-foreground">{d.description}</div>
      )}
      <MetaRow
        className="mt-auto gap-x-3"
        items={[
          `${d.panel_count} ${d.panel_count === 1 ? 'panel' : 'panels'}`,
          d.owner_name,
          formatRelativeUTC(new Date(d.updated_at)),
        ]}
      />
    </div>
  );
}

function DashboardRowMenu({ onDelete }: { onDelete?: () => void }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          className="flex h-6 w-6 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
          aria-label="More actions"
        >
          <MoreHorizontal className="h-3.5 w-3.5" strokeWidth={1.5} />
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="bg-popover border-border">
        <DropdownMenuItem
          onClick={onDelete} className="text-destructive focus:text-destructive focus:bg-destructive/10"
        >
          <Trash2 className="mr-2 h-3.5 w-3.5" strokeWidth={1.5} />
          Delete
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function DashCardList({ d, onDelete, canDelete }: DashCardProps) {
  return (
    <div data-testid="dashboard-card" data-dashboard-id={d.id} data-dashboard-name={d.name} data-panel-count={d.panel_count} className="group relative">
      <Link
        to={`/dashboards/${d.id}`}
        className="flex w-full items-center gap-4 py-2 pr-10 transition-colors hover:bg-card/50"
      >
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2 text-[12.5px] font-medium text-foreground">
            <span className="truncate">{d.name}</span>
            <VisibilityIcon visibility={d.visibility} className="w-[12px] h-[12px] shrink-0" />
          </div>
          {d.description && (
            <div className="truncate text-[11.5px] text-muted-foreground">{d.description}</div>
          )}
        </div>
        <div className="hidden sm:flex shrink-0 items-center gap-5 text-[11px] text-muted-foreground">
          <span className="w-[68px] tabular-nums">
            {d.panel_count} {d.panel_count === 1 ? 'panel' : 'panels'}
          </span>
          <span className="w-[110px] truncate">{d.owner_name}</span>
          <span className="w-[110px]">{formatRelativeUTC(new Date(d.updated_at))}</span>
        </div>
      </Link>
      {canDelete && (
        <div className="absolute top-1/2 -translate-y-1/2 right-2 opacity-100 md:opacity-0 md:group-hover:opacity-100 focus-within:opacity-100 transition-opacity">
          <DashboardRowMenu onDelete={onDelete} />
        </div>
      )}
    </div>
  );
}

interface RecentStripProps {
  recent: DashboardSummary[];
  onClose: () => void;
}

function RecentStrip({ recent, onClose }: RecentStripProps) {
  if (recent.length === 0) return null;
  return (
    <section>
      <div className="mb-1.5 flex items-center gap-1">
        <SectionLabel>Recently viewed</SectionLabel>
        <button
          type="button"
          onClick={onClose}
          className="flex h-5 w-5 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
          aria-label="Hide recently viewed"
          title="Hide"
        >
          <X className="w-3 h-3" strokeWidth={1.5} />
        </button>
      </div>
      <div className="flex flex-wrap gap-x-8 gap-y-2">
        {recent.slice(0, 4).map(d => (
          <Link key={d.id} to={`/dashboards/${d.id}`} className="group/recent min-w-0 max-w-[280px]">
            <div className="truncate text-[12.5px] font-medium text-foreground group-hover/recent:text-primary">{d.name}</div>
            <div className="text-[11px] text-muted-foreground">{formatRelativeUTC(new Date(d.updated_at))}</div>
          </Link>
        ))}
      </div>
    </section>
  );
}

export function Dashboards() {
  const { toast } = useToast();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { hasPermission, user } = useAuth();

  useDocumentTitle('Dashboards');

  const dashboardFilter = ((searchParams.get('filter') as FilterTab) || 'my');
  const setDashboardFilter = (filter: FilterTab) => {
    const params = new URLSearchParams(searchParams);
    params.set('filter', filter);
    setSearchParams(params);
  };

  // NAN-833: fetch both lists so the tab counts are independent.
  // useDashboards is server-filtered; if we only fetched the visible tab's
  // list, both counts would always read the same number (the visible one).
  const myQuery = useDashboards('my');
  const allQuery = useDashboards('all');
  const activeQuery = dashboardFilter === 'my' ? myQuery : allQuery;
  const dashboards = activeQuery.data;
  const loading = activeQuery.loading;
  const refetch = useCallback(() => {
    myQuery.refetch();
    allQuery.refetch();
  }, [myQuery, allQuery]);
  const { mutate: createDashboard, loading: creating } = useCreateDashboard();
  const { mutate: deleteDashboard } = useDeleteDashboard();
  const { mutate: importDashboard, loading: importing } = useImportDashboard();
  const { recentDashboardIds, removeRecentDashboard } = useRecentlyViewedDashboards();

  const canCreate = hasPermission('dashboards:create');
  // NAN-4600: generating a dashboard runs in the pivt panel (`@dashboard`);
  // creating a BLANK dashboard is the core dialog in every edition
  // (NAN-2356). `canGenerate` gates only the pivt affordances, on the
  // permissions /api/melod/dashboard/generate checks (NAN-4607).
  const { capabilities } = useCapabilities();
  const canGenerate =
    canCreate && capabilities.melod && hasPermission('melod:dashboard') && hasPermission('search:execute');
  // The server deletes only the owner's dashboards (admins: any), so the
  // action shows only where it can succeed.
  const isAdmin = hasPermission('settings:system');
  const canDeleteDashboard = (d: DashboardSummary) =>
    hasPermission('dashboards:delete') && (isAdmin || (!!user?.id && d.owner_id === user.id));

  const [searchQuery, setSearchQuery] = useState('');
  const [density, setDensity] = useViewPreference<Density>('dashboards', 'gallery');
  const [showRecent, setShowRecent] = useState(() => {
    try {
      return localStorage.getItem(RECENT_STRIP_HIDDEN_KEY) !== '1';
    } catch {
      return true;
    }
  });
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
  const [dashboardToDelete, setDashboardToDelete] = useState<DashboardSummary | null>(null);
  // Panel-first (NAN-4588): pivt asks for the brief in its own panel.
  const generateWithPivt = useCallback(() => openPivtPanel('@dashboard '), []);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const filteredDashboards = useMemo(() => {
    if (!dashboards) return [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return dashboards;
    return dashboards.filter(
      d =>
        d.name.toLowerCase().includes(q) ||
        (d.description?.toLowerCase().includes(q) ?? false),
    );
  }, [dashboards, searchQuery]);

  const recentlyViewedDashboards = useMemo(() => {
    // DSH48: resolve recents against the full ("all") list regardless of the
    // active tab. Resolving against the active tab (default "my") drops any
    // shared/public dashboard the user viewed under "All". "all" is a superset
    // of "my", so it covers both; fall back to the active list if it hasn't
    // loaded yet.
    const resolveList = allQuery.data ?? dashboards;
    if (!resolveList) return [];
    return recentDashboardIds
      .map(id => resolveList.find(x => x.id === id))
      .filter((x): x is DashboardSummary => x !== undefined)
      .slice(0, 4);
  }, [allQuery.data, dashboards, recentDashboardIds]);

  const handleHideRecent = () => {
    setShowRecent(false);
    try {
      localStorage.setItem(RECENT_STRIP_HIDDEN_KEY, '1');
    } catch {
      // ignore
    }
  };

  const openBlank = () => setCreateDialogOpen(true);

  const handleCreateDashboard = async (data: { name: string; description: string; visibility: DashboardVisibility }) => {
    try {
      const newDashboard: CreateDashboardRequest = {
        name: data.name,
        description: data.description || undefined,
        layout: { columns: 12, rowHeight: 100, items: [] },
        panels: [],
        visibility: data.visibility,
      };
      const created = await createDashboard(newDashboard);
      toast({ title: 'Dashboard created', description: `Dashboard "${data.name}" has been created.` });
      setCreateDialogOpen(false);
      refetch();
      // NAN-5328: the create sheet promises edit mode with the panel library.
      navigate(`/dashboards/${created.id}?edit=true`);
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to create dashboard',
        variant: 'destructive',
      });
      throw err;
    }
  };

  const handleDeleteDashboard = async () => {
    if (!dashboardToDelete) return;
    try {
      await deleteDashboard(dashboardToDelete.id);
      removeRecentDashboard(dashboardToDelete.id);
      toast({ title: 'Dashboard deleted', description: `Dashboard "${dashboardToDelete.name}" has been deleted.` });
      setDeleteDialogOpen(false);
      setDashboardToDelete(null);
      refetch();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to delete dashboard',
        variant: 'destructive',
      });
    }
  };

  const confirmDelete = (dashboard: DashboardSummary) => {
    setDashboardToDelete(dashboard);
    setDeleteDialogOpen(true);
  };

  const handleImportClick = () => fileInputRef.current?.click();

  const handleFileSelect = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    event.target.value = '';

    if (!file.name.endsWith('.json')) {
      toast({ title: 'Invalid file type', description: 'Please select a JSON file', variant: 'destructive' });
      return;
    }

    try {
      const text = await file.text();
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch (parseErr) {
        toast({
          title: 'Invalid JSON',
          description: parseErr instanceof Error ? parseErr.message : 'Failed to parse JSON file',
          variant: 'destructive',
        });
        return;
      }

      // DSH16: reject a structurally-invalid export up front so we surface a
      // clear error instead of importing it and navigating into a crash.
      const shapeError = validateDashboardImportShape(parsed);
      if (shapeError) {
        toast({
          title: 'Invalid dashboard export',
          description: shapeError,
          variant: 'destructive',
        });
        return;
      }

      const imported = await importDashboard({ json: text });
      toast({
        title: 'Dashboard imported',
        description: `Dashboard "${imported.name}" has been imported successfully`,
      });
      refetch();
      navigate(`/dashboards/${imported.id}`);
    } catch (err) {
      toast({
        title: 'Import failed',
        description: err instanceof Error ? err.message : 'Failed to import dashboard',
        variant: 'destructive',
      });
    }
  };

  // A failed list has an unknown count, not zero.
  const counts = useMemo(() => ({
    my: myQuery.error ? '-' : myQuery.data?.length ?? 0,
    all: allQuery.error ? '-' : allQuery.data?.length ?? 0,
  }), [myQuery.data, allQuery.data, myQuery.error, allQuery.error]);

  // NAN-5595: pivt knows which dashboards the analyst is browsing (context
  // only; opening one is a link, generating one is `@dashboard`).
  usePivtPage({
    icon: 'Grid',
    getContext: () => ({
      pageKey: 'dashboards',
      title: 'Dashboards',
      facts: [
        { label: 'showing', value: `${filteredDashboards.length} (${dashboardFilter === 'my' ? 'mine' : 'all'})` },
        ...(searchQuery.trim() ? [{ label: 'search', value: searchQuery.trim() }] : []),
      ],
      data: {
        counts,
        dashboards: filteredDashboards.slice(0, 20).map((d) => ({
          id: d.id,
          name: d.name.slice(0, 120),
          panels: d.panel_count,
          visibility: d.visibility,
          owner: d.owner_name ?? null,
          updated_at: d.updated_at,
        })),
      },
    }),
    suggestions: ['Which dashboard covers authentication?'],
  });

  return (
    <div className="flex w-full flex-col gap-4 px-1 sm:px-6 pt-5 pb-6">
      <input
        type="file"
        ref={fileInputRef}
        onChange={handleFileSelect}
        accept=".json"
        className="hidden"
      />

      {/* Page header */}
      <PageHeader
        title="Dashboards"
        description="Build, import, and share security monitoring views powered by saved nPL visualizations."
        actions={
          <>
            <Button variant="outline" size="sm" className="h-8" onClick={() => refetch()}>
              <RefreshCw className="w-[12px] h-[12px]" />
              Refresh
            </Button>
            {canCreate && (
              <Button
                variant="outline"
                size="sm"
                className="h-8"
                onClick={handleImportClick}
                disabled={importing}
              >
                {importing ? <LoadingIcon variant="stripes" className="w-[12px] h-[12px]" /> : <Upload className="w-[12px] h-[12px]" />}
                Import
              </Button>
            )}
            {canGenerate && (
              <Button variant="outline" size="sm" className="h-8" onClick={generateWithPivt}>
                <PivtIcon className="w-[12px] h-[12px]" />
                Generate with pivt
              </Button>
            )}
            {canCreate && (
              <Button size="sm" className="h-8" onClick={() => openBlank()}>
                <Plus className="w-[12px] h-[12px]" />
                New Dashboard
              </Button>
            )}
          </>
        }
      />

      {/* Tabs + search + density */}
      <div className="flex items-center gap-3 flex-wrap">
        <FilterTabs
          aria-label="Dashboards shown"
          value={dashboardFilter}
          onValueChange={setDashboardFilter}
          options={[
            { value: 'my', label: 'My dashboards', count: counts.my },
            { value: 'all', label: 'All', count: counts.all },
          ]}
        />

        <div className="flex-1 relative max-w-[380px]">
          <Search className="w-[13px] h-[13px] absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={searchQuery}
            onChange={e => setSearchQuery(e.target.value)}
            placeholder="Search dashboards, descriptions…"
            className="h-8 pl-8 text-[12px]"
          />
        </div>

        <div className="flex-1" />

        <div className="inline-flex items-center gap-1">
          <button
            type="button"
            onClick={() => setDensity('gallery')}
            className={cn(
              'h-8 w-8 rounded-md flex items-center justify-center',
              density === 'gallery'
                ? 'bg-muted text-foreground'
                : 'text-muted-foreground hover:text-foreground',
            )}
            aria-label="Gallery view"
            aria-pressed={density === 'gallery'}
          >
            <GridIcon className="w-[12px] h-[12px]" />
          </button>
          <button
            type="button"
            onClick={() => setDensity('list')}
            className={cn(
              'h-8 w-8 rounded-md flex items-center justify-center',
              density === 'list'
                ? 'bg-muted text-foreground'
                : 'text-muted-foreground hover:text-foreground',
            )}
            aria-label="List view"
            aria-pressed={density === 'list'}
          >
            <List className="w-[12px] h-[12px]" />
          </button>
        </div>
      </div>

      {/* Recently viewed */}
      {showRecent && !searchQuery && recentlyViewedDashboards.length > 0 && (
        <RecentStrip recent={recentlyViewedDashboards} onClose={handleHideRecent} />
      )}

      {/* Body */}
      {loading ? (
        <div className="flex items-center justify-center py-16">
          <LoadingIcon variant="stripes" className="w-6 h-6 text-primary" />
        </div>
      ) : activeQuery.error ? (
        <LoadErrorBanner what="dashboards" error={activeQuery.error} onRetry={refetch} />
      ) : filteredDashboards.length === 0 ? (
        <EmptyState
          searching={!!searchQuery}
          canCreate={canCreate}
          onNew={() => openBlank()}
          onAi={generateWithPivt}
          showAi={canGenerate}
        />
      ) : density === 'gallery' ? (
        <div className="flex flex-col gap-2">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
            {filteredDashboards.map(d => (
              <DashCardGallery
                key={d.id}
                d={d}
                density="gallery"
                onDelete={() => confirmDelete(d)}
                canDelete={canDeleteDashboard(d)}
              />
            ))}
          </div>
        </div>
      ) : (
        <div className="flex flex-col gap-2">
          <div className="divide-y divide-border/60 border-y border-border">
            {filteredDashboards.map(d => (
              <DashCardList
                key={d.id}
                d={d}
                density="list"
                onDelete={() => confirmDelete(d)}
                canDelete={canDeleteDashboard(d)}
              />
            ))}
          </div>
        </div>
      )}

      {/* Delete confirmation */}
      <ConfirmDialog
        open={deleteDialogOpen}
        onOpenChange={setDeleteDialogOpen}
        variant="danger"
        title="Delete dashboard"
        description={<>Delete &ldquo;{dashboardToDelete?.name}&rdquo;? This cannot be undone.</>}
        confirmLabel="Delete"
        onConfirm={handleDeleteDashboard}
      />

      {/* Blank create, every edition (NAN-2356). Generation is pivt (NAN-4600). */}
      <CreateDashboardDialog
        open={createDialogOpen}
        onOpenChange={setCreateDialogOpen}
        onCreate={handleCreateDashboard}
        creating={creating}
      />
    </div>
  );
}

function EmptyState({
  searching,
  canCreate,
  onNew,
  onAi,
  showAi,
}: {
  searching: boolean;
  canCreate: boolean;
  onNew: () => void;
  onAi: () => void;
  /** pivt generation available (meloD + chat); opens the pivt panel (NAN-4600). */
  showAi: boolean;
}) {
  if (searching) {
    return (
      <div className="text-center py-16">
        <div className="text-[12.5px] text-foreground font-medium">No matching dashboards</div>
        <div className="text-[11.5px] text-muted-foreground mt-1">Try a different search term.</div>
      </div>
    );
  }
  return (
    <div className="flex flex-col items-center gap-4 py-16 text-center">
      <div className="text-[12.5px] font-medium text-foreground">No dashboards yet</div>
      {canCreate && (
        <div className="flex flex-wrap items-center justify-center gap-2">
          <Button variant="outline" size="sm" onClick={onNew}>
            <Plus className="h-3.5 w-3.5" strokeWidth={1.5} />
            Blank canvas
          </Button>
          {showAi && (
            <Button variant="outline" size="sm" onClick={onAi}>
              <PivtIcon className="h-3.5 w-3.5" />
              Generate with pivt
            </Button>
          )}
        </div>
      )}
    </div>
  );
}

