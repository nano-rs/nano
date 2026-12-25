// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowUpRight,
  Check,
  Download,
  ListChecks,
  Pencil,
  Plus,
  Radio,
  RefreshCw,
  Search,
  ShieldCheck,
} from 'lucide-react';
import {
  api,
  formatOcsfClass,
  SOURCE_ONBOARDING_QUERY_KEY,
  type OnboardingStatus,
  type SourceOnboardingItem,
  type TelemetryFlowState,
  type UpdateSourceOnboardingInput,
} from '@/lib/api';
import { telemetryStatusMeta } from '@/components/migration/types';
import { useAuth } from '@/contexts/AuthContext';
import { useToast } from '@/hooks/use-toast';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { LogSourcesPageHeader, LogSourcesPageShell } from '@/components/add-data/LogSourcesPageShell';
import { LoadErrorBanner } from '@/components/ui/load-error-banner';
import { MetaRow } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { StatusText } from '@/components/ui/status-text';
import { Button } from '@/components/ui/button';
import { Term } from '@/components/ui/term';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { DatePicker } from '@/components/ui/date-picker';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { FormSheet } from '@/components/ui/detail-sheet';
import { cn } from '@/lib/utils';

type SourceFilter = 'all' | TelemetryFlowState | 'migrated_waiting';

const VALID_FILTERS: ReadonlySet<string> = new Set([
  'all',
  'flowing',
  'receiving_unparsed',
  'stale',
  'missing',
  'migrated_waiting',
]);

function parseFilterParam(raw: string | null, fallback: SourceFilter): SourceFilter {
  if (raw && VALID_FILTERS.has(raw)) return raw as SourceFilter;
  return fallback;
}

const CHECK_NAMES = ['Connected', 'Receiving', 'Parsing ≥99%', 'Used by rules', 'Healthy'] as const;

const PLAN_STATUS_OPTIONS: ReadonlyArray<{ value: OnboardingStatus; label: string }> = [
  { value: 'planned', label: 'Planned' },
  { value: 'in_progress', label: 'In progress' },
  { value: 'connected', label: 'Connected' },
  { value: 'verified', label: 'Verified' },
  { value: 'blocked', label: 'Blocked' },
  { value: 'completed', label: 'Completed' },
];

const btnCls = 'h-7 px-2 text-[11.5px]';

interface DraftFields {
  owner: string;
  targetDate: string | null;
  status: OnboardingStatus;
  priority: number;
  wave: string;
  notes: string;
}

const EMPTY_DRAFT: DraftFields = {
  owner: '',
  targetDate: null,
  status: 'planned',
  priority: 2,
  wave: '',
  notes: '',
};

function draftFromItem(item: SourceOnboardingItem): DraftFields {
  return {
    owner: item.owner ?? '',
    targetDate: item.targetDate ?? null,
    status: item.status,
    priority: item.priority ?? 2,
    wave: item.wave ?? '',
    notes: item.notes ?? '',
  };
}

function planStatusLabel(status: OnboardingStatus): string {
  return PLAN_STATUS_OPTIONS.find((opt) => opt.value === status)?.label ?? status;
}

function Field({ id, label, className, children }: { id: string; label: string; className?: string; children: ReactNode }) {
  return (
    <div className={cn('space-y-1.5', className)}>
      <Label htmlFor={id} className="block text-[11.5px] font-normal text-muted-foreground">
        {label}
      </Label>
      {children}
    </div>
  );
}

/** Five-step telemetry-driven onboarding readiness progress bar. */
function ProgressBar({ item }: { item: SourceOnboardingItem }) {
  const { progress, status } = item;
  const completed = status === 'completed';
  const hasLive = item.linkedLogSourceId !== null;
  const checks = [progress.c1, progress.c2, progress.c3, progress.c4, progress.c5];

  const gateTooltip = (ok: boolean, i: number): string => {
    const label = CHECK_NAMES[i];
    if (ok) return `${label}: passed`;
    if (hasLive && i === 1) return `${label}: quiet / stale`;
    if (hasLive && i === 2) {
      return progress.parsingKnown ? `${label}: below 99% parsed` : `${label}: telemetry unknown`;
    }
    if (i === 3) return `${label}: no rules using this source`;
    if (i === 4) return `${label}: waiting on gates C1–C4`;
    return `${label}: pending`;
  };

  return (
    <div className="min-w-[144px]">
      <div className="flex gap-1 mb-1">
        {checks.map((ok, i) => (
          <span
            key={CHECK_NAMES[i]}
            title={gateTooltip(ok, i)}
            className={cn(
              'h-1.5 flex-1 rounded-sm transition-colors bg-muted',
              completed && !progress.issue
                ? 'bg-success'
                : ok
                  ? 'bg-success'
                  : hasLive && i === 1
                    ? 'bg-destructive'
                    : hasLive && i === 2 && progress.parsingKnown
                      ? 'bg-destructive'
                      : '',
            )}
          />
        ))}
      </div>
      <span
        className={cn(
          'text-[11px]',
          progress.issue
            ? 'text-destructive'
            : progress.ready || completed
              ? 'text-success'
              : 'text-muted-foreground',
        )}
      >
        {progress.stage}
      </span>
    </div>
  );
}

function filterSourceItems(
  items: readonly SourceOnboardingItem[],
  filter: SourceFilter,
  search: string,
): SourceOnboardingItem[] {
  const q = search.trim().toLowerCase();
  return items.filter((item) => {
    if (filter === 'migrated_waiting') {
      if (!(item.migratedRuleCount > 0 && item.telemetry.state !== 'flowing')) return false;
    } else if (filter !== 'all' && item.telemetry.state !== filter) {
      return false;
    }
    if (!q) return true;
    const ocsfText = item.requiredOcsfClasses.map(formatOcsfClass).join(' ').toLowerCase();
    return (
      item.displayName.toLowerCase().includes(q) ||
      item.sourceKey.toLowerCase().includes(q) ||
      item.vendor.toLowerCase().includes(q) ||
      item.category.toLowerCase().includes(q) ||
      item.owner.toLowerCase().includes(q) ||
      item.wave.toLowerCase().includes(q) ||
      item.notes.toLowerCase().includes(q) ||
      ocsfText.includes(q)
    );
  });
}

export interface SourceOnboardingProps {
  /** When embedded inside SIEM migration, omits the outer LogSourcesPageShell. */
  embedded?: boolean;
  /** Optional initial filter preset (e.g. jump straight to missing sources after import). */
  initialFilter?: SourceFilter;
  /** Optional callback to switch to the rule migration tab when embedded. */
  onOpenWorkbench?: () => void;
}

export function SourceOnboarding({
  embedded = false,
  initialFilter = 'all',
  onOpenWorkbench,
}: SourceOnboardingProps) {
  useDocumentTitle(embedded ? 'SIEM migration' : 'Source onboarding');
  const { hasPermission } = useAuth();
  const canView = hasPermission('log_sources:view');
  const canEdit = hasPermission('log_sources:edit');
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const query = useQuery({
    queryKey: SOURCE_ONBOARDING_QUERY_KEY,
    queryFn: () => api.sourceOnboarding.list(),
    enabled: canView,
    refetchInterval: 60_000,
  });

  const [searchParams, setSearchParams] = useSearchParams();
  const urlFilter = parseFilterParam(searchParams.get('status'), initialFilter);
  const urlSearch = searchParams.get('q') ?? '';
  const [filter, setFilterState] = useState<SourceFilter>(urlFilter);
  const [search, setSearchState] = useState<string>(urlSearch);
  const prevUrlFilterRef = useRef<SourceFilter>(urlFilter);
  const prevUrlSearchRef = useRef<string>(urlSearch);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [draft, setDraft] = useState<DraftFields>(EMPTY_DRAFT);
  const [exporting, setExporting] = useState(false);

  useEffect(() => {
    if (prevUrlFilterRef.current !== urlFilter) {
      prevUrlFilterRef.current = urlFilter;
      setFilterState(urlFilter);
    }
  }, [urlFilter]);

  useEffect(() => {
    if (prevUrlSearchRef.current !== urlSearch) {
      prevUrlSearchRef.current = urlSearch;
      setSearchState(urlSearch);
    }
  }, [urlSearch]);

  const setFilter = useCallback(
    (next: SourceFilter) => {
      setFilterState(next);
      prevUrlFilterRef.current = next;
      setSearchParams(
        (prev) => {
          const params = new URLSearchParams(prev);
          if (next === initialFilter) {
            params.delete('status');
          } else {
            params.set('status', next);
          }
          return params;
        },
        { replace: true },
      );
    },
    [initialFilter, setSearchParams],
  );

  const setSearch = useCallback(
    (next: string) => {
      const nextUrlSearch = next.trim() === '' ? '' : next;
      setSearchState(next);
      prevUrlSearchRef.current = nextUrlSearch;
      setSearchParams(
        (prev) => {
          const params = new URLSearchParams(prev);
          if (nextUrlSearch === '') {
            params.delete('q');
          } else {
            params.set('q', nextUrlSearch);
          }
          return params;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  const updateMutation = useMutation({
    mutationFn: ({ sourceKey, patch }: { sourceKey: string; patch: UpdateSourceOnboardingInput }) =>
      api.sourceOnboarding.update(sourceKey, patch),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: SOURCE_ONBOARDING_QUERY_KEY });
      toast({ title: 'Onboarding tracker updated' });
      setSelectedKey(null);
    },
    onError: (err: Error) => {
      toast({
        title: 'Could not update source',
        description: err.message,
        variant: 'destructive',
      });
    },
  });

  const items = useMemo(() => query.data?.items ?? [], [query.data?.items]);
  const summary = useMemo(() => {
    if (query.data?.summary) return query.data.summary;
    return {
      total: items.length,
      flowing: items.filter((r) => r.telemetry.state === 'flowing').length,
      receivingUnparsed: items.filter((r) => r.telemetry.state === 'receiving_unparsed').length,
      stale: items.filter((r) => r.telemetry.state === 'stale').length,
      missing: items.filter((r) => r.telemetry.state === 'missing').length,
      completed: items.filter((r) => r.status === 'completed').length,
      ready: items.filter((r) => r.progress.ready).length,
      withDetections: items.filter((r) => r.liveRuleCount > 0 || r.migratedRuleCount > 0).length,
      totalMigratedRules: items.reduce((acc, r) => acc + r.migratedRuleCount, 0),
    };
  }, [query.data?.summary, items]);

  const totalLiveRules = useMemo(
    () => items.reduce((acc, r) => acc + r.liveRuleCount, 0),
    [items],
  );
  const migratedWaitingItems = useMemo(
    () => items.filter((r) => r.migratedRuleCount > 0 && r.telemetry.state !== 'flowing'),
    [items],
  );

  const shown = useMemo(() => filterSourceItems(items, filter, search), [items, filter, search]);
  const selectedItem = useMemo(
    () => (selectedKey ? items.find((r) => r.sourceKey === selectedKey) ?? null : null),
    [items, selectedKey],
  );

  const dirty = useMemo(() => {
    if (!selectedItem) return false;
    const base = draftFromItem(selectedItem);
    return (
      draft.owner !== base.owner ||
      draft.targetDate !== base.targetDate ||
      draft.status !== base.status ||
      draft.priority !== base.priority ||
      draft.wave !== base.wave ||
      draft.notes !== base.notes
    );
  }, [draft, selectedItem]);

  const openEditor = (item: SourceOnboardingItem) => {
    setDraft(draftFromItem(item));
    setSelectedKey(item.sourceKey);
  };

  const handleExportCsv = async () => {
    setExporting(true);
    try {
      const { blob, filename } = await api.sourceOnboarding.exportCsv();
      const url = URL.createObjectURL(blob);
      try {
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
      } finally {
        URL.revokeObjectURL(url);
      }
      toast({ title: `Exported ${filename}` });
    } catch (err) {
      toast({
        title: 'CSV export failed',
        description: err instanceof Error ? err.message : 'Try again',
        variant: 'destructive',
      });
    } finally {
      setExporting(false);
    }
  };

  const handleSave = () => {
    if (!selectedItem) return;
    const patch: UpdateSourceOnboardingInput = {
      owner: draft.owner.trim(),
      status: draft.status,
      priority: draft.priority,
      wave: draft.wave.trim(),
      notes: draft.notes.trim(),
    };
    if (draft.targetDate !== selectedItem.targetDate) {
      patch.targetDate = draft.targetDate;
    }
    updateMutation.mutate({ sourceKey: selectedItem.sourceKey, patch });
  };

  const filterButtons: ReadonlyArray<{ id: SourceFilter; label: string; count: number }> = [
    { id: 'all', label: 'All', count: items.length },
    { id: 'flowing', label: 'Flowing', count: summary.flowing },
    { id: 'receiving_unparsed', label: 'Unparsed', count: summary.receivingUnparsed },
    { id: 'stale', label: 'Stale', count: summary.stale },
    { id: 'missing', label: 'Missing', count: summary.missing },
    { id: 'migrated_waiting', label: 'Migrated waiting', count: migratedWaitingItems.length },
  ];

  const backendLabel =
    query.data?.backend === 'clickhouse' ? 'ClickHouse' : 'local event storage';
  const hasItems = items.length > 0;
  const hasActiveFilter = filter !== 'all' || search.trim().length > 0;

  const content = (
    <div
      className={cn('space-y-5 text-[12px]', embedded ? '' : 'px-6 py-5')}
      data-testid="source-onboarding-tracker"
    >
      {!canView ? (
        <div role="alert" className="border border-border rounded-md bg-card p-6 text-muted-foreground">
          Requires <code className="font-mono text-foreground">log_sources:view</code> permission to view live source onboarding telemetry.
        </div>
      ) : (
        <>
          <div className="border border-border rounded-md bg-card overflow-hidden">
            {hasItems && (
              <div className="flex flex-wrap items-center gap-2 px-4 py-3 border-b border-border">
                <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Telemetry status filter">
                  {filterButtons.map((btn) => (
                    <Button
                      key={btn.id}
                      type="button"
                      size="sm"
                      variant={filter === btn.id ? 'secondary' : 'ghost'}
                      className={btnCls}
                      aria-pressed={filter === btn.id}
                      onClick={() => setFilter(btn.id)}
                    >
                      {btn.label}
                      <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums ml-1">
                        {btn.count}
                      </span>
                    </Button>
                  ))}
                </div>

                <div className="ml-auto flex items-center gap-2 flex-wrap">
                  <div role="search" className="flex items-center">
                    <Input
                      type="search"
                      className="h-7 w-60 text-[12px]"
                      placeholder="Filter sources, keys, owners, OCSF…"
                      aria-label="Filter sources"
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                    />
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className={btnCls}
                    onClick={() => {
                      void query.refetch();
                    }}
                    disabled={query.isFetching}
                    aria-label="Refresh onboarding status"
                  >
                    <RefreshCw
                      className={cn('w-3 h-3', query.isFetching && 'animate-spin')}
                      strokeWidth={1.5}
                    />
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className={btnCls}
                    onClick={handleExportCsv}
                    disabled={exporting || query.isError}
                    data-testid="source-onboarding-export-csv"
                  >
                    <Download className="w-3 h-3" strokeWidth={1.5} />
                    Export CSV
                  </Button>
                </div>
              </div>
            )}

            {query.isError ? (
              <div className="p-6">
                <LoadErrorBanner
                  what="source onboarding tracker"
                  error={query.error}
                  onRetry={() => {
                    void query.refetch();
                  }}
                  retrying={query.isFetching}
                />
              </div>
            ) : query.isPending ? (
              <p className="px-6 py-12 text-center text-muted-foreground" role="status">
                Loading source onboarding telemetry…
              </p>
            ) : !hasItems ? (
              <div
                className="flex flex-col items-center justify-center text-center px-6 py-20"
                data-testid="source-onboarding-empty-state"
              >
                <div className="w-11 h-11 rounded-lg border border-border bg-muted/30 flex items-center justify-center text-muted-foreground mb-4">
                  <Radio className="w-5 h-5" strokeWidth={1.5} aria-hidden="true" />
                </div>
                <h2 className="text-[14px] font-medium text-foreground text-balance">
                  No tracked sources yet
                </h2>
                <p className="mt-1.5 max-w-[380px] text-[12.5px] leading-relaxed text-muted-foreground text-pretty">
                  Connect a log source or migrate legacy SIEM rules to track ingestion readiness and parsing coverage here.
                </p>
                <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5">
                  <Button asChild size="sm" className="h-8 px-3 text-[12px]">
                    <Link to="/ingestion/log-sources/new">
                      <Plus className="w-3.5 h-3.5" strokeWidth={1.5} />
                      Add log source
                    </Link>
                  </Button>
                  {onOpenWorkbench ? (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-8 px-3 text-[12px]"
                      onClick={onOpenWorkbench}
                    >
                      <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.5} />
                      Migrate SIEM rules
                    </Button>
                  ) : (
                    <Button asChild variant="outline" size="sm" className="h-8 px-3 text-[12px]">
                      <Link to="/ingestion/migration?tab=workbench">
                        <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.5} />
                        Migrate SIEM rules
                      </Link>
                    </Button>
                  )}
                </div>
              </div>
            ) : shown.length === 0 ? (
              <div
                className="flex flex-col items-center justify-center text-center px-6 py-14"
                data-testid="source-onboarding-filtered-empty"
              >
                <div className="w-9 h-9 rounded-lg border border-border bg-muted/30 flex items-center justify-center text-muted-foreground mb-3">
                  <Search className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
                </div>
                <h2 className="text-[13px] font-medium text-foreground text-balance">
                  No matching log sources
                </h2>
                <p className="mt-1 max-w-[340px] text-[12px] text-muted-foreground text-pretty">
                  Try adjusting your search query or switching to a different status filter.
                </p>
                {hasActiveFilter && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="mt-4 h-7 px-3 text-[11.5px]"
                    onClick={() => {
                      setFilter('all');
                      setSearch('');
                    }}
                  >
                    Reset filters
                  </Button>
                )}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[1120px] text-left border-collapse">
                  <thead className="bg-muted/30 text-[11px] font-medium text-muted-foreground">
                    <tr>
                      <th className="px-3.5 py-2.5 font-medium">Source</th>
                      <th className="px-3.5 py-2.5 font-medium">Telemetry status</th>
                      <th className="px-3.5 py-2.5 font-medium">Onboarding readiness</th>
                      <th className="px-3.5 py-2.5 font-medium">Required <Term id="ocsf">OCSF</Term> 1.10</th>
                      <th className="px-3.5 py-2.5 font-medium text-right">Live rules</th>
                      <th className="px-3.5 py-2.5 font-medium text-right">Migrated waiting</th>
                      <th className="px-3.5 py-2.5 font-medium">Owner / Target</th>
                      <th className="px-3.5 py-2.5 font-medium text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((item) => {
                      const statusMeta = telemetryStatusMeta(item.telemetry.state);
                      const waitingHighlight =
                        item.migratedRuleCount > 0 && item.telemetry.state !== 'flowing';
                      const onboardHref = `/ingestion/log-sources/new?source=${encodeURIComponent(item.sourceKey)}`;
                      const secondaryParts = [
                        item.priority === 1 ? 'P1' : null,
                        item.status !== 'planned' ? planStatusLabel(item.status) : null,
                        item.vendor || null,
                        item.wave || null,
                        item.notes || null,
                      ].filter(Boolean);

                      return (
                        <tr
                          key={item.sourceKey}
                          data-testid={`onboarding-row-${item.sourceKey}`}
                          className={cn(
                            'border-t border-border transition-colors hover:bg-muted/20',
                            selectedKey === item.sourceKey && 'bg-primary/5',
                          )}
                        >
                          <td className="px-3.5 py-2.5 align-top">
                            <button
                              type="button"
                              onClick={() => openEditor(item)}
                              className="text-left group block w-full"
                            >
                              <div className="flex items-baseline gap-2 flex-wrap">
                                <span className="font-medium text-foreground group-hover:text-primary transition-colors">
                                  {item.displayName}
                                </span>
                                <span className="font-mono text-[10.5px] text-muted-foreground">
                                  {item.sourceKey}
                                </span>
                              </div>
                              {secondaryParts.length > 0 && (
                                <MetaRow
                                  className="mt-0.5 gap-x-2.5 text-[11px] max-w-[300px]"
                                  items={secondaryParts}
                                />
                              )}
                            </button>
                          </td>

                          <td className="px-3.5 py-2.5 align-top">
                            <StatusText
                              tone={item.telemetry.state === 'flowing' ? 'neutral' : statusMeta.tone}
                              dot={item.telemetry.state !== 'flowing'}
                            >
                              {statusMeta.label}
                            </StatusText>
                            <MetaRow
                              className="mt-0.5 gap-x-2.5 text-[10.5px] font-mono tabular-nums"
                              items={
                                item.telemetry.state === 'missing'
                                  ? ['No events received']
                                  : [
                                      item.telemetry.eps != null
                                        ? `${item.telemetry.eps.toLocaleString(undefined, { maximumFractionDigits: 1 })} eps`
                                        : item.telemetry.eventsLast24h != null
                                          ? `${item.telemetry.eventsLast24h.toLocaleString()} / 24h`
                                          : 'Live',
                                      item.telemetry.parseSuccessPct != null
                                        ? `${item.telemetry.parseSuccessPct.toFixed(1)}% parsed`
                                        : null,
                                    ]
                              }
                            />
                          </td>

                          <td className="px-3.5 py-2.5 align-top">
                            <ProgressBar item={item} />
                          </td>

                          <td className="px-3.5 py-2.5 align-top">
                            {item.requiredOcsfClasses.length > 0 ? (
                              <div className="flex flex-wrap gap-x-2.5 gap-y-0.5 max-w-[220px] font-mono text-[10.5px] text-foreground">
                                {item.requiredOcsfClasses.map((cls) => (
                                  <span key={cls}>{formatOcsfClass(cls)}</span>
                                ))}
                              </div>
                            ) : (
                              <span className="font-mono text-[10.5px] text-muted-foreground">—</span>
                            )}
                          </td>

                          <td className="px-3.5 py-2.5 align-top text-right font-mono text-[11.5px] tabular-nums">
                            {item.liveRuleCount}
                          </td>

                          <td
                            className={cn(
                              'px-3.5 py-2.5 align-top text-right font-mono text-[11.5px] tabular-nums',
                              waitingHighlight
                                ? 'text-warning font-medium'
                                : 'text-muted-foreground',
                            )}
                          >
                            {item.migratedRuleCount}
                            {waitingHighlight && (
                              <div className="font-sans text-[10.5px] font-normal">waiting on source</div>
                            )}
                          </td>

                          <td className="px-3.5 py-2.5 align-top text-[11px]">
                            <div className="font-mono text-foreground">
                              {item.owner || <span className="font-sans text-muted-foreground">Unassigned</span>}
                            </div>
                            <MetaRow className="gap-x-2 text-[10.5px]">
                              <span className="font-mono tabular-nums">{item.targetDate ?? 'No target'}</span>
                              {item.progress.late && (
                                <span className="text-destructive font-medium">Past due</span>
                              )}
                            </MetaRow>
                          </td>

                          <td className="px-3.5 py-2.5 align-top text-right">
                            <div className="inline-flex items-center justify-end gap-1.5">
                              {item.telemetry.state !== 'flowing' ? (
                                <Button
                                  asChild
                                  size="sm"
                                  variant="outline"
                                  className={cn(btnCls, 'border-primary/40 text-primary hover:bg-primary/10')}
                                >
                                  <Link to={onboardHref} data-testid={`onboard-source-link-${item.sourceKey}`}>
                                    <Plus className="w-3 h-3" strokeWidth={1.5} />
                                    Onboard source
                                  </Link>
                                </Button>
                              ) : item.linkedLogSourceId ? (
                                <Button asChild size="sm" variant="ghost" className={btnCls}>
                                  <Link to={`/ingestion/log-sources/${encodeURIComponent(item.linkedLogSourceId)}`}>
                                    View source
                                    <ArrowUpRight className="w-3 h-3" strokeWidth={1.5} />
                                  </Link>
                                </Button>
                              ) : (
                                <Button asChild size="sm" variant="outline" className={btnCls}>
                                  <Link to={onboardHref} data-testid={`onboard-source-link-${item.sourceKey}`}>
                                    Onboard source
                                  </Link>
                                </Button>
                              )}
                              <Button
                                type="button"
                                size="sm"
                                variant="ghost"
                                className="h-7 w-7 p-0"
                                aria-label={`Edit ${item.displayName}`}
                                onClick={() => openEditor(item)}
                              >
                                <Pencil className="w-3.5 h-3.5" strokeWidth={1.5} />
                              </Button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {hasItems && (
              <div className="border-t border-border px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                <span className="tabular-nums">
                  Showing <span className="font-mono text-foreground">{shown.length}</span> of{' '}
                  <span className="font-mono text-foreground">{items.length}</span> sources
                </span>
                <span>Telemetry via {backendLabel}</span>
              </div>
            )}
          </div>
        </>
      )}

      {/* Edit Planning Metadata FormSheet (CLAUDE.md NAN-3209 right-side sheet) */}
      <FormSheet
        open={selectedItem !== null}
        onOpenChange={(open) => {
          if (!open) setSelectedKey(null);
        }}
        size="md"
        breadcrumb={['Ingestion', 'Migration', 'Onboarding']}
        title={selectedItem?.displayName ?? 'Source onboarding'}
        meta={
          selectedItem ? (
            <>
              <span>{selectedItem.sourceKey}</span>
              <span>{telemetryStatusMeta(selectedItem.telemetry.state).label}</span>
              <span>{selectedItem.liveRuleCount} live rules</span>
              <span>{selectedItem.migratedRuleCount} migrated rules</span>
            </>
          ) : undefined
        }
        guardDirty={dirty}
        pending={updateMutation.isPending}
        submitLabel="Save plan"
        submitDisabled={!canEdit || !dirty}
        onSubmit={handleSave}
        footerStart={
          selectedItem && selectedItem.telemetry.state !== 'flowing' ? (
            <Button asChild type="button" size="sm" variant="outline" className={btnCls}>
              <Link to={`/ingestion/log-sources/new?source=${encodeURIComponent(selectedItem.sourceKey)}`}>
                <Plus className="w-3 h-3" strokeWidth={1.5} />
                Onboard source
              </Link>
            </Button>
          ) : null
        }
      >
        {selectedItem && (
          <div className="space-y-4 text-[12px]">
            <div className="grid grid-cols-2 gap-3">
              <Field id="so-owner" label="Owner">
                <Input
                  id="so-owner"
                  name="owner"
                  className="h-8 font-mono text-[12px]"
                  placeholder="secops-team or email"
                  value={draft.owner}
                  disabled={!canEdit}
                  onChange={(e) => setDraft((prev) => ({ ...prev, owner: e.target.value }))}
                />
              </Field>

              <Field id="so-status" label="Onboarding status">
                <Select
                  value={draft.status}
                  disabled={!canEdit}
                  onValueChange={(value) =>
                    setDraft((prev) => ({ ...prev, status: value as OnboardingStatus }))
                  }
                >
                  <SelectTrigger id="so-status" className="h-8 px-2.5 text-[12px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {PLAN_STATUS_OPTIONS.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        {opt.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>

              <Field id="so-wave" label="Wave">
                <Input
                  id="so-wave"
                  name="wave"
                  className="h-8 text-[12px]"
                  placeholder="Wave 1"
                  value={draft.wave}
                  disabled={!canEdit}
                  onChange={(e) => setDraft((prev) => ({ ...prev, wave: e.target.value }))}
                />
              </Field>

              <Field id="so-priority" label="Priority">
                <Select
                  value={String(draft.priority)}
                  disabled={!canEdit}
                  onValueChange={(value) =>
                    setDraft((prev) => ({ ...prev, priority: Number(value) }))
                  }
                >
                  <SelectTrigger id="so-priority" className="h-8 px-2.5 font-mono text-[12px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {[1, 2, 3].map((p) => (
                      <SelectItem key={p} value={String(p)} className="font-mono">
                        P{p}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>

              <Field id="so-target-date" label="Target date" className="col-span-2">
                <DatePicker
                  id="so-target-date"
                  className="w-[calc(50%-0.375rem)]"
                  value={draft.targetDate}
                  disabled={!canEdit}
                  placeholder="No target date"
                  onChange={(targetDate) => setDraft((prev) => ({ ...prev, targetDate }))}
                />
              </Field>
            </div>

            <Field id="so-notes" label="Notes">
              <Textarea
                id="so-notes"
                name="notes"
                rows={3}
                className="min-h-[64px] text-[12px]"
                placeholder="Change ticket, collector owner, firewall request, or blocker…"
                value={draft.notes}
                disabled={!canEdit}
                onChange={(e) => setDraft((prev) => ({ ...prev, notes: e.target.value }))}
              />
            </Field>

            {!canEdit && (
              <p className="font-mono text-[10.5px] text-muted-foreground">
                Read-only: requires <code className="text-foreground">log_sources:edit</code> to update onboarding metadata.
              </p>
            )}

            <div className="border-t border-border pt-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <SectionLabel as="h3">Live telemetry (read-only)</SectionLabel>
                <span className="text-[11px] text-muted-foreground">
                  {selectedItem.telemetry.backend === 'clickhouse'
                    ? 'ClickHouse'
                    : 'Local event storage'}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-2 border border-border rounded-md p-2.5 bg-muted/20 text-[11px]">
                <div>
                  <div className="text-[10.5px] text-muted-foreground">Status</div>
                  <div>{telemetryStatusMeta(selectedItem.telemetry.state).label}</div>
                </div>
                <div>
                  <div className="text-[10.5px] text-muted-foreground">Throughput</div>
                  <div className="font-mono tabular-nums">
                    {selectedItem.telemetry.eps != null
                      ? `${selectedItem.telemetry.eps.toFixed(2)} eps`
                      : selectedItem.telemetry.eventsLast24h != null
                        ? `${selectedItem.telemetry.eventsLast24h.toLocaleString()} / 24h`
                        : '—'}
                  </div>
                </div>
                <div>
                  <div className="text-[10.5px] text-muted-foreground">Parse rate</div>
                  <div className="font-mono tabular-nums">
                    {selectedItem.telemetry.parseSuccessPct != null
                      ? `${selectedItem.telemetry.parseSuccessPct.toFixed(1)}%`
                      : 'Unknown'}
                  </div>
                </div>
                <div>
                  <div className="text-[10.5px] text-muted-foreground">Last event</div>
                  <div className="font-mono truncate">{selectedItem.telemetry.lastEventAt ?? '—'}</div>
                </div>
              </div>
            </div>

            <div className="space-y-1">
              <SectionLabel as="h3">Readiness checklist (read-only)</SectionLabel>
              {[
                selectedItem.progress.c1,
                selectedItem.progress.c2,
                selectedItem.progress.c3,
                selectedItem.progress.c4,
                selectedItem.progress.c5,
              ].map((ok, i) => (
                <div
                  key={CHECK_NAMES[i]}
                  className="border-b border-border py-1.5 flex items-center gap-3 text-[11.5px]"
                >
                  <span className={ok ? 'text-primary' : 'text-muted-foreground'}>
                    {ok ? <Check className="w-3 h-3" strokeWidth={1.75} /> : '—'}
                  </span>
                  <span className="w-28">{CHECK_NAMES[i]}</span>
                  <span className="font-mono text-[10.5px] text-muted-foreground truncate">
                    {i === 0
                      ? selectedItem.linkedLogSourceName ?? 'No live source linked'
                      : i === 1
                        ? selectedItem.telemetry.lastEventAt ?? 'No recent events'
                        : i === 2
                          ? selectedItem.telemetry.parseSuccessPct == null
                            ? 'Parsing telemetry unknown'
                            : `${selectedItem.telemetry.parseSuccessPct.toFixed(1)}% parsed`
                          : i === 3
                            ? `${selectedItem.liveRuleCount} live, ${selectedItem.migratedRuleCount} migrated`
                            : selectedItem.progress.stage}
                  </span>
                </div>
              ))}
            </div>

            <div className="space-y-1.5">
              <SectionLabel as="h3">Required OCSF 1.10 classes</SectionLabel>
              <div className="flex flex-wrap gap-x-2.5 gap-y-1 font-mono text-[11px]">
                {selectedItem.requiredOcsfClasses.length > 0 ? (
                  selectedItem.requiredOcsfClasses.map((cls) => (
                    <span key={cls}>{formatOcsfClass(cls)}</span>
                  ))
                ) : (
                  <span className="font-sans text-muted-foreground">None declared</span>
                )}
              </div>
            </div>
          </div>
        )}
      </FormSheet>
    </div>
  );

  if (embedded) {
    return content;
  }

  return (
    <LogSourcesPageShell active="onboarding" testId="source-onboarding-page" className="text-[12px]">
      <LogSourcesPageHeader
        icon={ListChecks}
        title="Source onboarding"
        description="Track every log source required by live and migrated detections as status reconciles against telemetry."
        meta={
          <MetaRow>
            <span className="tabular-nums">
              <span className="font-mono text-foreground">{totalLiveRules}</span> live rules
            </span>
            <span className="tabular-nums">
              <span className="font-mono text-foreground">{summary.totalMigratedRules}</span> migrated rules
            </span>
          </MetaRow>
        }
      />
      {content}
    </LogSourcesPageShell>
  );
}

export default SourceOnboarding;
