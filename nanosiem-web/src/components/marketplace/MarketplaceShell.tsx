// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState } from 'react';
import { AlertTriangle, Bot, Check, ChevronDown, Cloud, Database, Plug, RefreshCw, Search as SearchIcon, Shield, Star, Users, X as XIcon, Box, FileDown } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import type { CatalogStats, EnrichmentMarketplaceRepo } from '@/lib/api/marketplace';
import { formatUTCCompact } from '@/lib/date-utils';
import { cn } from '@/lib/utils';
import { isFirstPartyRepo } from '@/lib/api/marketplace-inventory';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';
import { Term } from '@/components/ui/term';
import { FilterTabs } from '@/components/ui/filter-tabs';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { SectionLabel } from '@/components/ui/section-label';
import { Stat, StatStrip } from '@/components/ui/stat-strip';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { Kbd } from '@/components/ui/kbd';
import { Empty } from '@/components/ui/empty';

export type CategoryFilter = 'all' | 'data' | 'agent' | 'identity' | 'collector';

export interface CategoryChip {
  id: CategoryFilter;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

export const CATEGORY_CHIPS: CategoryChip[] = [
  { id: 'all',      label: 'All',      icon: Box },
  { id: 'data',     label: 'Data',     icon: Database },
  { id: 'agent',    label: 'Agent',    icon: Bot },
  { id: 'identity', label: 'Identity', icon: Users },
  { id: 'collector', label: 'Collector', icon: Plug },
];

interface SectionDef {
  key: 'popular' | 'security' | 'cloud';
  title: string;
  icon: React.ReactNode;
  slugs: string[];
}

export const SECTIONS: SectionDef[] = [
  {
    key: 'popular',
    title: 'Popular integrations',
    icon: <Star className="w-[12px] h-[12px] text-muted-foreground" />,
    slugs: ['abuseipdb', 'virustotal', 'google-workspace', 'greynoise'],
  },
  {
    key: 'security',
    title: 'Security tools',
    icon: <Shield className="w-[12px] h-[12px] text-muted-foreground" />,
    slugs: [
      'malwarebazaar',
      'otx-alienvault',
      'shodan',
      'urlhaus',
      'threatfox',
      'tor-exit-nodes',
      'spur_anonymous_residential',
      'spur-anonymous-residential',
      'spur_dch',
      'spur-dch',
      'spur_ip_context',
      'spur-ip-context',
    ],
  },
  {
    key: 'cloud',
    title: 'Cloud infrastructure',
    icon: <Cloud className="w-[12px] h-[12px] text-muted-foreground" />,
    slugs: ['ipinfo-lite', 'ipinfo_lite', 'active-directory', 'entra-id', 'okta', 'workday'],
  },
];

export const SECTIONED_SLUGS = new Set(SECTIONS.flatMap(s => s.slugs));

/**
 * Open the Platform feeds "Import file" picker already mounted on Marketplace
 * (UI-009), keeping air-gap imports on a single direct control without looping
 * through a redirect stub.
 */
export function openPlatformFeedsImport(): boolean {
  const importBtn = document.querySelector<HTMLButtonElement>('[data-testid="platform-feeds-import"]');
  if (importBtn && !importBtn.disabled) {
    importBtn.click();
    return true;
  }
  const card = document.querySelector<HTMLElement>('[data-testid="platform-feeds-card"]');
  if (card) {
    card.scrollIntoView?.({ behavior: 'smooth', block: 'center' });
    return true;
  }
  return false;
}

interface MarketplacePageShellProps<Filter extends string> {
  repos: EnrichmentMarketplaceRepo[];
  airGap: boolean;
  onImportBundle?: () => void;
  headerActions?: React.ReactNode;
  statsStrip: React.ReactNode;
  coverage?: React.ReactNode;
  chips: { id: Filter; label: string; count: number }[];
  categoryFilter: Filter;
  setCategoryFilter: (value: Filter) => void;
  searchQuery: string;
  setSearchQuery: (value: string) => void;
  installedOnly: boolean;
  toggleInstalledOnly: () => void;
  toggleLabel?: string;
  sourcesMenu: React.ReactNode;
  children: React.ReactNode;
  overlays?: React.ReactNode;
}

export function MarketplacePageShell<Filter extends string>({
  repos, airGap, onImportBundle, headerActions, statsStrip, coverage, chips,
  categoryFilter, setCategoryFilter, searchQuery, setSearchQuery, installedOnly,
  toggleInstalledOnly, toggleLabel = 'Installed only', sourcesMenu, children, overlays,
}: MarketplacePageShellProps<Filter>) {
  const repoCount = repos.length;
  const lastSyncedAt = repos
    .map(r => r.last_synced_at)
    .filter((s): s is string => !!s)
    .sort()
    .at(-1);

  // Hotkey: "/" focuses the Marketplace filter input when not typing in an
  // editable control. Leave ⌘K/Ctrl+K uncaptured so global CommandPalette owns it.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName?.toLowerCase();
      const isEditable =
        tag === 'input' ||
        tag === 'textarea' ||
        tag === 'select' ||
        target?.isContentEditable === true ||
        Boolean(target?.closest?.('.cm-editor'));
      if (e.key === '/' && !isEditable) {
        e.preventDefault();
        document.getElementById('marketplace-search')?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  return (
    <div className="flex w-full flex-col px-1 sm:px-6 pt-5 pb-6">
      {/* Header */}
      <PageHeader
        title="Marketplace"
        description="Install and manage enrichment providers, threat feeds, identity lookups, and pull collectors."
        meta={
          <MetaRow>
            <span className="whitespace-nowrap tabular-nums">
              {repoCount}{' '}
              {repoCount === 1 ? 'repository' : 'repositories'}
            </span>
            {repoCount > 0 && (
              <span className="inline-flex items-center whitespace-nowrap">{repoCadenceLabel(repos)}</span>
            )}
            {lastSyncedAt && (
              <span className="inline-flex items-center whitespace-nowrap">
                Last sync <span className="font-mono text-foreground">{formatUTCCompact(lastSyncedAt)}</span>
              </span>
            )}
          </MetaRow>
        }
        actions={
          <>
            {/* Air-gap: threat-intel/data comes in via signed bundles, so make
                import a single direct CTA that opens Platform feeds Import file (UI-009). */}
            {airGap && (
              <Button
                size="sm"
                className="h-8 rounded-md text-[12px]"
                onClick={() => (onImportBundle ? onImportBundle() : openPlatformFeedsImport())}
                data-testid="marketplace-airgap-import"
              >
                <FileDown className="w-3.5 h-3.5" /> Import feed bundle
              </Button>
            )}
            {headerActions}
          </>
        }
      />

      {/* Stats strip */}
      {statsStrip}

      {/* Coverage hero — fetched independently from catalog/repos. The
          server returns a 6h effective-scope-partitioned Valkey cache
          hit, so the typical load is sub-millisecond; the manual-refresh
          button invalidates only the caller's partition. Skeleton renders
          while the first fetch is in flight so the catalog grid is unblocked. */}
      {coverage}

      {/* Repository controls are hidden in air-gap mode (GitHub-backed,
          egress-only). A side-load banner keeps that surface honest without
          repeating the header import button (UI-009). */}
      {airGap && (
        <p className="mt-4 text-[12px] text-muted-foreground">
          <span className="font-medium text-foreground"><Term id="air-gapped">Air-gapped</Term> install.</span>{' '}
          Repository sync is off. Import signed <Term id="feed-bundle">feed bundles</Term> using Platform feeds or the import button above.
        </p>
      )}

      {/* Filter bar */}
      <div className="mt-5 flex flex-wrap items-center gap-2">
        <div className="flex items-center gap-1.5 flex-wrap">
          <FilterTabs
            aria-label="Integration type"
            value={categoryFilter}
            onValueChange={setCategoryFilter}
            options={chips.map(c => ({ value: c.id, label: c.label, count: c.count }))}
          />
        </div>
        <div className="flex items-center gap-2 min-w-[200px] max-w-[360px] flex-1 h-8 px-2.5 rounded-md border border-border focus-within:border-primary/50">
          <SearchIcon className="w-[13px] h-[13px] text-muted-foreground" />
          <Input
            id="marketplace-search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search enrichments, telemetry, vendors…"
            className="flex-1 bg-transparent border-0 p-0 h-auto text-[12.5px] focus-visible:ring-0 focus-visible:ring-offset-0 shadow-none"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery('')}
              className="text-muted-foreground hover:text-foreground"
              aria-label="Clear search"
            >
              <XIcon className="w-[11px] h-[11px]" />
            </button>
          )}
          {!searchQuery && <Kbd title="Press / to search">/</Kbd>}
        </div>
        <button
          type="button"
          onClick={toggleInstalledOnly}
          className={cn(
            'h-8 px-2.5 rounded-md border text-[12px] flex items-center gap-1.5 transition-colors',
            installedOnly
              ? 'bg-muted border-border text-foreground'
              : 'border-border text-muted-foreground hover:text-foreground',
          )}
          aria-pressed={installedOnly}
        >
          {installedOnly && <Check className="w-[11px] h-[11px]" />} {toggleLabel}
        </button>
        {!airGap && (
          <>
            {sourcesMenu}
          </>
        )}
      </div>

      {/* Card grid */}
      {children}

      {overlays}
    </div>
  );
}

export function countForCategory(cat: CategoryFilter, stats: CatalogStats | null, collectorCount: number): number {
  if (!stats) return 0;
  if (cat === 'all') return stats.total_entries;
  if (cat === 'data') return stats.data_count;
  if (cat === 'agent') return stats.agent_count;
  if (cat === 'identity') return stats.identity_count;
  if (cat === 'collector') return collectorCount;
  return 0;
}

export function StatsStrip({ tiles }: { tiles: { label: string; value: number }[] }) {
  return (
    <StatStrip className="mt-4">
      {tiles.map(tile => <Stat key={tile.label} label={tile.label} value={tile.value} />)}
    </StatStrip>
  );
}

type RepoHealth = 'good' | 'warn' | 'danger';

function getRepoHealth(repo: EnrichmentMarketplaceRepo, syncingId: string | null): RepoHealth {
  if (repo.last_sync_status === 'failed') return 'danger';
  if (
    syncingId === repo.id ||
    repo.last_sync_status === 'syncing' ||
    repo.last_sync_status === 'pending' ||
    repo.last_sync_status === 'stale'
  ) {
    return 'warn';
  }
  if (repo.last_sync_status !== 'success' || !repo.last_synced_at) return 'warn';

  const lastSyncedAt = Date.parse(repo.last_synced_at);
  const staleAfterMs = Math.max(repo.sync_interval_hours, 1) * 60 * 60 * 1000;
  return Number.isNaN(lastSyncedAt) || Date.now() - lastSyncedAt > staleAfterMs ? 'warn' : 'good';
}

const HEALTH_TONE: Record<RepoHealth, StatusTone> = { good: 'success', warn: 'warning', danger: 'danger' };

function rollupHealth(repos: EnrichmentMarketplaceRepo[], syncingId: string | null): RepoHealth {
  const health = repos.map(repo => getRepoHealth(repo, syncingId));
  if (health.includes('danger')) return 'danger';
  if (health.includes('warn') || repos.length === 0) return 'warn';
  return 'good';
}

function rollupLabel(repos: EnrichmentMarketplaceRepo[], syncingId: string | null): string {
  if (repos.length === 0) return 'No repository sources configured';
  const health = repos.map(repo => getRepoHealth(repo, syncingId));
  const failed = health.filter(value => value === 'danger').length;
  const attention = health.filter(value => value === 'warn').length;
  if (failed > 0) return `${failed} source${failed === 1 ? '' : 's'} failed to sync`;
  if (attention > 0) return `${attention} source${attention === 1 ? '' : 's'} need attention`;
  return `All ${repos.length} source${repos.length === 1 ? '' : 's'} synced`;
}

function repoStatusLabel(repo: EnrichmentMarketplaceRepo, syncingId: string | null): string {
  if (syncingId === repo.id || repo.last_sync_status === 'syncing' || repo.last_sync_status === 'pending') {
    return 'Syncing';
  }
  if (repo.last_sync_status === 'failed') return 'Sync failed';
  if (getRepoHealth(repo, syncingId) === 'warn' && repo.last_synced_at) return 'Behind';
  if (repo.last_sync_status === 'success' && repo.last_synced_at) {
    return `Synced ${formatUTCCompact(repo.last_synced_at)}`;
  }
  return 'Not synced';
}

function repoPurpose(repo: EnrichmentMarketplaceRepo): { kind: string; detail: string } {
  const identity = `${repo.slug} ${repo.name} ${repo.url}`.toLowerCase();
  if (identity.includes('nano-integrations') || identity.includes('nano integrations')) {
    return {
      kind: 'Data collection',
      detail: 'Scheduled pull collectors for events and logs from external platforms.',
    };
  }
  if (identity.includes('nano-enrichments') || identity.includes('nano enrichments')) {
    return {
      kind: 'Data enrichment',
      detail: 'Threat intel, lookups and transforms for telemetry already in nano.',
    };
  }
  return {
    kind: 'Marketplace source',
    detail: repo.description || 'A Git-backed source of installable marketplace content.',
  };
}

function repoContentCount(repo: EnrichmentMarketplaceRepo): string {
  const kind = repoPurpose(repo).kind;
  const noun = kind === 'Data enrichment'
    ? 'enrichments'
    : kind === 'Data collection'
      ? 'collectors'
      : 'items';
  return `${repo.enrichment_count} ${noun}`;
}

export function repoCadenceLabel(repos: EnrichmentMarketplaceRepo[]): string {
  const intervals = [...new Set(
    repos
      .filter(repo => repo.auto_sync_enabled)
      .map(repo => repo.sync_interval_hours)
      .filter(hours => Number.isFinite(hours) && hours > 0),
  )];
  if (intervals.length === 0) return 'Auto-sync off';
  if (intervals.length > 1) return 'Auto-sync by source schedule';
  const hours = intervals[0];
  return `Auto-sync every ${hours}h`;
}

interface SourcesMenuProps {
  repos: EnrichmentMarketplaceRepo[];
  syncingId: string | null;
  /** Omitted for callers without `enrichments:configure`: no sync control. */
  onSync?: (id: string) => void;
}

/**
 * The first-party catalog sources and their sync state (NAN-4946: there is no
 * way to add a third-party repository; sync now is the only action).
 */
export function SourcesMenu({ repos, syncingId, onSync }: SourcesMenuProps) {
  const [open, setOpen] = useState(false);
  const tone = HEALTH_TONE[rollupHealth(repos, syncingId)];
  const summary = rollupLabel(repos, syncingId);

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          aria-label={`${summary}. ${open ? 'Hide' : 'Show'} repository sources`}
          title={summary}
          className={cn(
            'flex h-8 shrink-0 items-center gap-2 whitespace-nowrap rounded-md border border-border px-2.5 text-[12px] transition-colors',
            open ? 'bg-muted text-foreground' : 'text-muted-foreground hover:text-foreground',
          )}
        >
          <StatusText tone={tone}>Sources</StatusText>
          <span className="tabular-nums">{repos.length}</span>
          <ChevronDown className={cn('w-[11px] h-[11px] transition-transform', open && 'rotate-180')} />
        </button>
      </PopoverTrigger>
      <PopoverContent
        id="marketplace-repository-sources"
        aria-label="Repository sources"
        align="end"
        className="w-[min(560px,calc(100vw-3rem))] p-1.5"
      >
          <div className="flex items-center gap-3 px-2 pt-1.5 pb-2">
            <SectionLabel>Repository sources</SectionLabel>
            <span className="min-w-0 truncate text-[11px] text-muted-foreground">{summary}</span>
          </div>

          <TooltipProvider delayDuration={250}>
            <div className="max-h-[min(420px,70vh)] overflow-y-auto">
              {repos.length === 0 ? (
                <div className="px-2 py-5 text-center text-[12px] text-muted-foreground">
                  No repository sources configured
                </div>
              ) : repos.map(repo => {
                const isSyncing = syncingId === repo.id || repo.last_sync_status === 'syncing' || repo.last_sync_status === 'pending';
                const purpose = repoPurpose(repo);
                return (
                  <div key={repo.id} className="flex items-center gap-2.5 rounded-md px-2 py-2 hover:bg-muted/30">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <span className="truncate text-[12px] text-foreground underline decoration-dotted decoration-muted-foreground/60 underline-offset-2 cursor-help" tabIndex={0}>
                              {repo.name}
                            </span>
                          </TooltipTrigger>
                          <TooltipContent side="top" align="start" sideOffset={7} className="max-w-[320px] px-3 py-2">
                            <div className="text-[11px] font-medium text-primary">
                              {purpose.kind}
                            </div>
                            <div className="mt-1 text-[11px] leading-relaxed text-popover-foreground">
                              {purpose.detail}
                            </div>
                          </TooltipContent>
                        </Tooltip>
                        {!isFirstPartyRepo(repo) && <span className="shrink-0 text-[11px] text-warning">Retired</span>}
                        <span className="hidden shrink-0 text-[11px] tabular-nums text-muted-foreground sm:inline">
                          {repoContentCount(repo)}
                        </span>
                      </div>
                      <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">{repo.url}</div>
                    </div>
                    <div className="hidden shrink-0 flex-col items-end gap-0.5 sm:flex">
                      <span className="flex gap-2 font-mono text-[11px] text-muted-foreground">
                        <span>{repo.branch}</span>
                        {repo.last_sync_commit && <span>{repo.last_sync_commit.slice(0, 7)}</span>}
                      </span>
                      <StatusText tone={HEALTH_TONE[getRepoHealth(repo, syncingId)]} className="text-[11px]">
                        {repoStatusLabel(repo, syncingId)}
                      </StatusText>
                    </div>
                    {onSync && <button
                      type="button"
                      onClick={() => onSync(repo.id)}
                      disabled={isSyncing}
                      aria-label={`Sync ${repo.name}`}
                      className="inline-flex h-7 shrink-0 items-center gap-1 rounded-md px-2 text-[11.5px] text-muted-foreground hover:bg-primary/10 hover:text-primary disabled:opacity-50"
                    >
                      <RefreshCw className={cn('w-[10px] h-[10px]', isSyncing && 'animate-spin')} />
                      Sync
                    </button>}
                  </div>
                );
              })}
            </div>
          </TooltipProvider>
      </PopoverContent>
    </Popover>
  );
}

interface SectionProps {
  icon: React.ReactNode;
  title: string;
  count: number;
  children: React.ReactNode;
}

export function Section({ icon, title, count, children }: SectionProps) {
  return (
    <section>
      <div className="flex items-center gap-2 mb-2.5">
        {icon}
        <h2 className="text-[12.5px] font-semibold text-foreground">{title}</h2>
        <span className="text-[11px] tabular-nums text-muted-foreground">{count}</span>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
        {children}
      </div>
    </section>
  );
}

export function EmptyState() {
  return (
    <Empty className="mt-8" title="No integrations matched." description="Try clearing filters." />
  );
}

/**
 * NAN-3761: the catalog could not be loaded. Never rendered as "No
 * integrations matched": an empty list after a failed load is unknown, not
 * empty.
 */
export function LoadErrorState({ what, onRetry, retrying = false }: { what: string; onRetry: () => void; retrying?: boolean }) {
  return (
    <div role="alert" className="mt-8 py-12 text-center">
      <AlertTriangle className="w-6 h-6 text-destructive/80 mx-auto mb-3" />
      <div className="text-[12.5px] font-medium text-foreground">Could not load {what}.</div>
      <div className="text-[12px] text-muted-foreground mt-1">
        The list below is incomplete, not empty. Retry to load it again.
      </div>
      <Button size="sm" variant="outline" className="mt-3 h-8 text-[12px]" onClick={onRetry} disabled={retrying}>
        <RefreshCw className={cn('w-3.5 h-3.5', retrying && 'animate-spin')} /> Retry
      </Button>
    </div>
  );
}
