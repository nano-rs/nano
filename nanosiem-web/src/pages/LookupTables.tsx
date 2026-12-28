// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-509 — Lookup Tables list. Ports `design-ref/shadcn/lookup-landing.jsx`
// to the redesign density (10–13px, mono, 1px borders, no shadows). Replaces
// the pre-redesign 3-col card grid with a dense-table list + scope filters
// + sort buttons + search-as-you-type.

import { Term } from '@/components/ui/term';
import { queryReferencesLookupTable } from './lookup-table-helpers';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ChevronRight,
  Database,
  MoreHorizontal,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { useAuth } from '@/contexts/AuthContext';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useDeleteLookupTable, useLookupTables } from '@/hooks/use-api';
import { useToast } from '@/hooks/use-toast';
import { api, type LookupTable } from '@/lib/api';
import { cn } from '@/lib/utils';
import { formatUTC, formatUTCCompact } from '@/lib/date-utils';

import { SourceTag, type LookupSource } from '@/components/lookup/shared';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import {
  InspectorCard,
  InspectorFactGrid,
  InspectorField,
  MasterDetailLayout,
} from '@/components/ui/inspector-card';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { FilterTabs } from '@/components/ui/filter-tabs';
import { InputGroup } from '@/components/ui/input-group';

type Scope = 'all' | 'used' | 'unused' | 'mine';
type SortKey = 'updated' | 'name' | 'rows' | 'used';

const SCOPES: Array<{ id: Scope; label: string }> = [
  { id: 'all',    label: 'All' },
  { id: 'used',   label: 'In use' },
  { id: 'unused', label: 'Unused' },
  { id: 'mine',   label: 'Mine' },
];

const SORT_KEYS: SortKey[] = ['updated', 'name', 'rows', 'used'];
const SORT_LABELS: Record<SortKey, string> = { updated: 'Updated', name: 'Name', rows: 'Rows', used: 'Used by' };

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function LookupTables() {
  useDocumentTitle('Lookup tables');

  const navigate = useNavigate();
  const { toast } = useToast();
  const { user, hasPermission } = useAuth();
  const canCreate = hasPermission('lookup:create');
  const canEdit = hasPermission('lookup:edit');
  const canDelete = hasPermission('lookup:delete');
  const canReplace = canCreate && canEdit;
  const canViewDetections = hasPermission('detections:view');
  const { data: tables, loading, refetch } = useLookupTables();
  const { mutate: deleteTable } = useDeleteLookupTable();

  const [query, setQuery] = useState('');
  const [scope, setScope] = useState<Scope>('all');
  const [sort, setSort] = useState<SortKey>('updated');
  const [selectedTableId, setSelectedTableId] = useState<string | null>(null);
  const [tableToDelete, setTableToDelete] = useState<LookupTable | null>(null);
  const [usageCounts, setUsageCounts] = useState<Map<string, number> | null>(null);
  const [sourceByTable, setSourceByTable] = useState<Map<string, LookupSource>>(new Map());
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map());

  const registerRowRef = useCallback((id: string, el: HTMLTableRowElement | null) => {
    if (el) rowRefs.current.set(id, el);
    else rowRefs.current.delete(id);
  }, []);

  const handleKeyboardSelect = useCallback((nextId: string) => {
    const active = document.activeElement;
    const focusInTableRow =
      active instanceof HTMLElement && Boolean(active.closest('[data-testid="lookup-table-row"]'));
    setSelectedTableId(nextId);
    if (focusInTableRow) {
      rowRefs.current.get(nextId)?.focus();
    }
  }, []);

  const all = useMemo<LookupTable[]>(() => tables ?? [], [tables]);

  // Compute rule usage counts once when the user has detections:view.
  useEffect(() => {
    if (!canViewDetections || all.length === 0) {
      setUsageCounts(canViewDetections ? new Map() : null);
      return;
    }
    let cancelled = false;
    api
      .listDetections()
      .then((rules) => {
        if (cancelled) return;
        const active = rules.filter((r) => !r.archived);
        const countsMap = new Map<string, number>();
        for (const t of all) {
          let count = 0;
          for (const rule of active) {
            if (rule.query && queryReferencesLookupTable(rule.query, t.name)) {
              count += 1;
            }
          }
          countsMap.set(t.name.toLowerCase(), count);
        }
        setUsageCounts(countsMap);
      })
      .catch(() => {
        if (!cancelled) setUsageCounts(null);
      });
    return () => {
      cancelled = true;
    };
  }, [all, canViewDetections]);

  // Derive real source (URL vs Upload) from scheduled ingestion configuration.
  useEffect(() => {
    if (all.length === 0) {
      setSourceByTable(new Map());
      return;
    }
    let cancelled = false;
    const toProbe = all.slice(0, 50);
    Promise.allSettled(
      toProbe.map(async (t) => {
        const job = await api.getLookupIngestion(t.name);
        return [t.name.toLowerCase(), job ? ('url' as LookupSource) : null] as const;
      }),
    ).then((results) => {
      if (cancelled) return;
      const next = new Map<string, LookupSource>();
      for (const res of results) {
        if (res.status === 'fulfilled' && res.value[1]) {
          next.set(res.value[0], res.value[1]);
        }
      }
      setSourceByTable(next);
    });
    return () => {
      cancelled = true;
    };
  }, [all]);

  const isOwnedByCurrentUser = useCallback(
    (t: LookupTable): boolean => {
      if (!user || !t.created_by) return false;
      if (user.id && t.created_by.id === user.id) return true;
      if (user.email && t.created_by.email?.toLowerCase() === user.email.toLowerCase()) return true;
      return false;
    },
    [user],
  );

  const hasUsageData = canViewDetections && usageCounts !== null;
  const visibleScopes = useMemo(
    () => (hasUsageData ? SCOPES : SCOPES.filter((s) => s.id === 'all' || s.id === 'mine')),
    [hasUsageData],
  );
  const visibleSortKeys = useMemo(
    () => (hasUsageData ? SORT_KEYS : SORT_KEYS.filter((k) => k !== 'used')),
    [hasUsageData],
  );

  // Reset scope/sort if usage data becomes unavailable.
  const effectiveScope: Scope =
    !hasUsageData && (scope === 'used' || scope === 'unused') ? 'all' : scope;
  const effectiveSort: SortKey = !hasUsageData && sort === 'used' ? 'updated' : sort;

  const filtered = useMemo<LookupTable[]>(() => {
    let list = all.slice();
    if (effectiveScope === 'mine') {
      list = list.filter(isOwnedByCurrentUser);
    } else if (effectiveScope === 'used' && usageCounts) {
      list = list.filter((t) => (usageCounts.get(t.name.toLowerCase()) ?? 0) > 0);
    } else if (effectiveScope === 'unused' && usageCounts) {
      list = list.filter((t) => (usageCounts.get(t.name.toLowerCase()) ?? 0) === 0);
    }
    const needle = query.trim().toLowerCase();
    if (needle) {
      list = list.filter(
        (t) =>
          t.name.toLowerCase().includes(needle) ||
          (t.description?.toLowerCase() ?? '').includes(needle),
      );
    }
    if (effectiveSort === 'name') list.sort((a, b) => a.name.localeCompare(b.name));
    else if (effectiveSort === 'rows') list.sort((a, b) => b.row_count - a.row_count);
    else if (effectiveSort === 'used' && usageCounts) {
      list.sort(
        (a, b) =>
          (usageCounts.get(b.name.toLowerCase()) ?? 0) - (usageCounts.get(a.name.toLowerCase()) ?? 0) ||
          a.name.localeCompare(b.name),
      );
    } else list.sort((a, b) => b.updated_at.localeCompare(a.updated_at));
    return list;
  }, [all, effectiveScope, effectiveSort, query, usageCounts, isOwnedByCurrentUser]);

  const visibleTableIds = useMemo(() => filtered.map((t) => t.id), [filtered]);
  const selectedTable = useMemo(
    () => (selectedTableId ? filtered.find((t) => t.id === selectedTableId) ?? null : null),
    [filtered, selectedTableId],
  );

  // Clear selection cleanly whenever the selected table is deleted or filtered out.
  useEffect(() => {
    if (selectedTableId && !filtered.some((t) => t.id === selectedTableId)) {
      setSelectedTableId(null);
    }
  }, [filtered, selectedTableId]);

  const totalRows = useMemo(() => all.reduce((acc, t) => acc + t.row_count, 0), [all]);

  const pivtActions = useMemo(
    () => [
      definePivtAction<{ scope?: Scope; query?: string }>({
        name: 'lookups.filter',
        description: 'Filter lookup tables by scope (all, used, unused, mine) or search text.',
        params: {
          scope: { type: 'enum', description: 'Lookup table scope', values: visibleScopes.map((s) => s.id) },
          query: { type: 'string', description: 'Name/description filter (empty clears)', maxLength: 200 },
        },
        permission: 'lookup:view',
        mutates: false,
        run: async (p) => {
          if (p.scope !== undefined) setScope(p.scope);
          if (p.query !== undefined) setQuery(p.query);
          return { summary: 'Filtered lookup tables' };
        },
      }),
    ],
    [visibleScopes],
  );

  usePivtPage({
    icon: 'Grid',
    getContext: () => ({
      pageKey: 'lookup-tables',
      title: 'Lookup Tables',
      entity: selectedTable
        ? { kind: 'lookup_table', id: selectedTable.id, name: selectedTable.name }
        : undefined,
      facts: [
        { label: 'showing', value: `${filtered.length} of ${all.length} tables` },
        { label: 'total rows', value: totalRows.toLocaleString() },
        { label: 'filter', value: `${effectiveScope} · sort:${effectiveSort}${query ? ` · "${query}"` : ''}` },
        ...(selectedTable ? [{ label: 'selected', value: selectedTable.name }] : []),
      ],
      data: {
        filters: { scope: effectiveScope, sort: effectiveSort, query: query || null },
        counts: { total: all.length, showing: filtered.length, total_rows: totalRows },
        tables: filtered.slice(0, 15).map((t) => ({
          name: t.name,
          row_count: t.row_count,
          source: sourceByTable.get(t.name.toLowerCase()) ?? null,
          rule_usage: usageCounts?.get(t.name.toLowerCase()) ?? null,
          description: t.description ?? null,
        })),
      },
    }),
    actions: pivtActions,
    suggestions: [
      'Which lookup tables are not used by any rule?',
      'Show me how to join one of these lookup tables in nPL',
    ],
  });

  const counts: Record<Scope, number> = useMemo(() => {
    let used = 0;
    let unused = 0;
    let mine = 0;
    for (const t of all) {
      if (isOwnedByCurrentUser(t)) mine += 1;
      if (usageCounts) {
        if ((usageCounts.get(t.name.toLowerCase()) ?? 0) > 0) used += 1;
        else unused += 1;
      }
    }
    return { all: all.length, used, unused, mine };
  }, [all, usageCounts, isOwnedByCurrentUser]);

  const handleDelete = async () => {
    if (!tableToDelete) return;
    const deletedId = tableToDelete.id;
    const deletedName = tableToDelete.name;
    try {
      await deleteTable(deletedName);
      toast({ title: 'Lookup table deleted', description: deletedName });
      setSelectedTableId((prev) => (prev === deletedId ? null : prev));
      setTableToDelete(null);
      refetch();
    } catch (err) {
      toast({
        title: 'Failed to delete',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    }
  };

  return (
    <div className="flex w-full flex-col px-6 pt-5 pb-6">
      {/* Header — global TopBar (AppBreadcrumbs) renders the breadcrumb */}
      <PageHeader
        title={<Term id="lookup-table">Lookup tables</Term>}
        description="Manage reference datasets used to enrich events and match assets in nPL queries and rules."
        meta={
          <MetaRow
            items={[
              <span key="rows" className="tabular-nums">
                {totalRows.toLocaleString()}{' '}
                row{totalRows === 1 ? '' : 's'} total
              </span>,
            ]}
          />
        }
        actions={
          <>
            <InputGroup icon={Search} size="sm" className="w-[240px]">
              <Input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search tables…"
                className="h-8 text-[12px]"
              />
            </InputGroup>
            {canCreate && (
              <Button size="sm" onClick={() => navigate('/rules/lookup-tables/new')}>
                <Plus className="w-[13px] h-[13px]" strokeWidth={1.5} />
                New lookup table
              </Button>
            )}
          </>
        }
      />

      {/* Toolbar — scope filters + sort */}
      <div className="mt-4 flex items-center gap-x-4 gap-y-2 flex-wrap">
        <FilterTabs
          aria-label="Lookup tables shown"
          value={effectiveScope}
          onValueChange={setScope}
          options={visibleScopes.map((s) => ({ value: s.id, label: s.label, count: counts[s.id] }))}
        />
        <div className="flex items-center gap-1 text-[12px] text-muted-foreground">
          <span className="mr-1">Sort by</span>
          {visibleSortKeys.map((s) => (
            <button
              key={s}
              type="button"
              aria-pressed={effectiveSort === s}
              onClick={() => setSort(s)}
              className={cn(
                'h-7 rounded-md px-2 transition-colors',
                effectiveSort === s ? 'bg-muted text-foreground' : 'hover:text-foreground',
              )}
            >
              {SORT_LABELS[s]}
            </button>
          ))}
        </div>
      </div>

      {/* List + inline adjacent InspectorCard */}
      <div className="mt-3">
        {loading ? (
          <div className="p-12 flex items-center justify-center">
            <LoadingIcon variant="stripes" className="w-5 h-5 text-muted-foreground" strokeWidth={1.5} />
          </div>
        ) : filtered.length === 0 ? (
          <div className="py-16 text-center text-[12.5px] text-muted-foreground border-t border-border">
            {all.length === 0 ? 'No lookup tables yet.' : 'No tables match.'}
          </div>
        ) : (
          <MasterDetailLayout
            itemIds={visibleTableIds}
            selectedId={selectedTable?.id ?? null}
            onSelectId={handleKeyboardSelect}
            onCloseInspector={() => setSelectedTableId(null)}
            keyboardEnabled={!tableToDelete}
            inspector={
              selectedTable ? (
                <LookupTableInspectorCard
                  table={selectedTable}
                  source={sourceByTable.get(selectedTable.name.toLowerCase()) ?? null}
                  usedByCount={
                    usageCounts ? (usageCounts.get(selectedTable.name.toLowerCase()) ?? 0) : null
                  }
                  canViewDetections={canViewDetections}
                  canReplace={canReplace}
                  canDelete={canDelete}
                  onClose={() => setSelectedTableId(null)}
                  onOpen={() =>
                    navigate(`/rules/lookup-tables/${encodeURIComponent(selectedTable.name)}`)
                  }
                  onDelete={() => setTableToDelete(selectedTable)}
                />
              ) : null
            }
          >
            <div className="@container/table min-w-0 overflow-x-auto">
              <table className="w-full min-w-[460px] table-fixed text-[12px]">
                <thead>
                  <tr className="h-8 border-b border-border text-left text-[11.5px] font-medium text-muted-foreground">
                    <th className="py-1.5 pr-3 font-medium">Name</th>
                    <th className="w-[80px] py-1.5 pr-3 text-right font-medium">Rows</th>
                    <th className="w-[68px] py-1.5 pr-3 text-right font-medium @max-[760px]/table:hidden">Size</th>
                    <th className="w-[80px] py-1.5 pr-3 font-medium @max-[680px]/table:hidden">Source</th>
                    <th className="w-[96px] py-1.5 pr-3 font-medium @max-[840px]/table:hidden">Owner</th>
                    <th className="w-[76px] py-1.5 pr-3 text-right font-medium">Used by</th>
                    <th className="w-[80px] py-1.5 pr-2 text-right font-medium">Updated</th>
                    <th className="w-[28px] py-1.5 font-medium" aria-label="Actions" />
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {filtered.map((t) => (
                    <LookupRow
                      key={t.id}
                      table={t}
                      source={sourceByTable.get(t.name.toLowerCase()) ?? null}
                      usedByCount={usageCounts ? (usageCounts.get(t.name.toLowerCase()) ?? 0) : null}
                      isSelected={selectedTable?.id === t.id}
                      canReplace={canReplace}
                      canDelete={canDelete}
                      rowRef={(el) => registerRowRef(t.id, el)}
                      onSelect={() =>
                        setSelectedTableId((prev) => (prev === t.id ? null : t.id))
                      }
                      onOpen={() =>
                        navigate(`/rules/lookup-tables/${encodeURIComponent(t.name)}`)
                      }
                      onReplace={() =>
                        navigate(`/rules/lookup-tables/new?update=${encodeURIComponent(t.name)}`)
                      }
                      onDelete={() => setTableToDelete(t)}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          </MasterDetailLayout>
        )}
      </div>

      {/* Delete confirmation */}
      <ConfirmDialog
        open={!!tableToDelete}
        onOpenChange={(open) => !open && setTableToDelete(null)}
        variant="danger"
        title="Delete lookup table"
        description={
          <>
            Permanently delete <span className="font-mono">{tableToDelete?.name}</span>? All rows
            and its import settings are removed, and rules that use it will fail until you point them at another table.
          </>
        }
        confirmLabel="Delete"
        onConfirm={handleDelete}
      />
    </div>
  );
}

// ------------------------------------------------------------------
// Inline InspectorCard
// ------------------------------------------------------------------

interface LookupTableInspectorCardProps {
  table: LookupTable;
  source: LookupSource | null;
  usedByCount: number | null;
  canViewDetections: boolean;
  canReplace: boolean;
  canDelete: boolean;
  onClose: () => void;
  onOpen: () => void;
  onDelete: () => void;
}

function LookupTableInspectorCard({
  table,
  source,
  usedByCount,
  canViewDetections,
  canReplace,
  canDelete,
  onClose,
  onOpen,
  onDelete,
}: LookupTableInspectorCardProps) {
  const replaceHref = `/rules/lookup-tables/new?update=${encodeURIComponent(table.name)}`;
  const ownerLabel = table.created_by?.name || table.created_by?.email || '-';
  const updatedUtc = formatUTC(table.updated_at);
  const updatedCompact = formatUTCCompact(table.updated_at);
  const usedByLabel =
    usedByCount === null
      ? '-'
      : usedByCount === 0
        ? '0 rules'
        : `${usedByCount} rule${usedByCount === 1 ? '' : 's'}`;

  return (
    <InspectorCard
      title={table.name}
      titleMono
      titleTooltip={table.name}
      icon={<Database className="w-3.5 h-3.5" strokeWidth={1.5} />}
      badge={
        table.primary_key ? (
          <span className="font-mono text-[11px] text-muted-foreground">
            pk: {table.primary_key}
          </span>
        ) : undefined
      }
      subtitle={
        table.description?.trim() ? (
          <span className="line-clamp-2">{table.description.trim()}</span>
        ) : undefined
      }
      onClose={onClose}
      closeTestId="lookup-inspector-close"
      data-testid="lookup-inspector-card"
      footer={
        <div className="flex w-full flex-col gap-2">
          {(canReplace || canDelete) && (
            <div className="flex items-center gap-1.5">
              {canReplace && (
                <Button asChild size="sm" variant="outline" className="h-8 flex-1 text-[12px]">
                  <Link to={replaceHref} data-testid="lookup-inspector-replace-link">
                    <RefreshCw className="w-3.5 h-3.5" strokeWidth={1.5} />
                    Replace data
                  </Link>
                </Button>
              )}
              {canDelete && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  data-testid="lookup-inspector-delete-btn"
                  onClick={onDelete}
                  className={cn(
                    'h-8 text-[12px] text-destructive hover:bg-destructive/10 hover:text-destructive',
                    !canReplace && 'flex-1',
                  )}
                  aria-label={`Delete ${table.name}`}
                >
                  <Trash2 className="w-3.5 h-3.5" strokeWidth={1.5} />
                  {!canReplace && 'Delete'}
                </Button>
              )}
            </div>
          )}
          <Button
            type="button"
            size="sm"
            variant="default"
            data-testid="lookup-inspector-open-btn"
            onClick={onOpen}
            className="h-8 w-full text-[12px]"
          >
            Open table
          </Button>
        </div>
      }
    >
      <InspectorFactGrid>
        <InspectorField
          label="Rows"
          mono
          valueTestId="lookup-inspector-rows"
          value={table.row_count.toLocaleString()}
        />
        <InspectorField
          label="Size"
          mono
          valueTestId="lookup-inspector-size"
          value={formatBytes(table.size_bytes)}
        />
        <InspectorField
          hidden={!table.columns?.length}
          label="Columns"
          mono
          value={String(table.columns?.length ?? 0)}
        />
        <InspectorField
          label="Source"
          valueTestId="lookup-inspector-source"
          value={source ? <SourceTag source={source} /> : 'Local'}
        />
        <InspectorField
          label="Owner"
          truncate
          title={table.created_by?.email}
          valueTestId="lookup-inspector-owner"
          value={ownerLabel}
        />
        <InspectorField
          hidden={!canViewDetections}
          label="Used by"
          tabular
          valueTestId="lookup-inspector-usage"
          value={usedByLabel}
        />
        <InspectorField
          label="Updated"
          mono
          title={updatedUtc}
          valueTestId="lookup-inspector-updated"
          value={updatedCompact}
        />
      </InspectorFactGrid>
    </InspectorCard>
  );
}

// ------------------------------------------------------------------
// Row
// ------------------------------------------------------------------

interface LookupRowProps {
  table: LookupTable;
  source: LookupSource | null;
  usedByCount: number | null;
  isSelected: boolean;
  canReplace: boolean;
  canDelete: boolean;
  rowRef: (el: HTMLTableRowElement | null) => void;
  onSelect: () => void;
  onOpen: () => void;
  onReplace: () => void;
  onDelete: () => void;
}

function LookupRow({
  table,
  source,
  usedByCount,
  isSelected,
  canReplace,
  canDelete,
  rowRef,
  onSelect,
  onOpen,
  onReplace,
  onDelete,
}: LookupRowProps) {
  const detailHref = `/rules/lookup-tables/${encodeURIComponent(table.name)}`;

  return (
    <tr
      ref={rowRef}
      data-testid="lookup-table-row"
      data-lookup-row-id={table.id}
      data-table-name={table.name}
      data-selected={isSelected ? 'true' : 'false'}
      tabIndex={0}
      onClick={onSelect}
      onDoubleClick={onOpen}
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget) return;
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onSelect();
        }
      }}
      className={cn(
        'group cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring',
        isSelected ? 'bg-primary/[0.08] hover:bg-primary/[0.10]' : 'hover:bg-card/50',
      )}
    >
      <td className="py-2 pr-3 align-middle min-w-0">
        <div className="flex items-start gap-2.5 min-w-0">
          <Database
            className="mt-0.5 w-[13px] h-[13px] text-muted-foreground shrink-0"
            strokeWidth={1.5}
          />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 min-w-0">
              <Link
                to={detailHref}
                onClick={(e) => e.stopPropagation()}
                onDoubleClick={(e) => e.stopPropagation()}
                className="truncate text-[12.5px] font-mono text-foreground hover:text-primary transition-colors"
                title={table.name}
              >
                {table.name}
              </Link>
              {table.primary_key && (
                <span className="shrink-0 font-mono text-[11px] text-muted-foreground">
                  pk: <span>{table.primary_key}</span>
                </span>
              )}
            </div>
            {table.description && (
              <div className="text-[11px] text-muted-foreground truncate mt-0.5">
                {table.description}
              </div>
            )}
          </div>
        </div>
      </td>
      <td className="py-2 pr-3 align-middle text-right font-mono text-[11px] text-foreground/80 tabular-nums">
        {table.row_count.toLocaleString()}
      </td>
      <td className="py-2 pr-3 align-middle text-right font-mono text-[11px] tabular-nums text-muted-foreground @max-[760px]/table:hidden">
        {formatBytes(table.size_bytes)}
      </td>
      <td className="py-2 pr-3 align-middle @max-[680px]/table:hidden">
        {source ? (
          <SourceTag source={source} />
        ) : (
          <span className="text-[11px] text-muted-foreground">Local</span>
        )}
      </td>
      <td
        className={cn(
          'py-2 pr-3 align-middle text-[11px] truncate @max-[840px]/table:hidden',
          table.created_by ? 'text-foreground/80' : 'text-muted-foreground/60',
        )}
        title={table.created_by?.email}
      >
        {table.created_by?.name || table.created_by?.email || '-'}
      </td>
      <td
        className={cn(
          'py-2 pr-3 align-middle text-right text-[11px] tabular-nums',
          usedByCount && usedByCount > 0 ? 'text-foreground/80' : 'text-muted-foreground/60',
        )}
      >
        {usedByCount === null ? '-' : usedByCount === 0 ? '0' : `${usedByCount} rule${usedByCount === 1 ? '' : 's'}`}
      </td>
      <td
        className="py-2 pr-2 align-middle text-right text-[11px] tabular-nums text-muted-foreground truncate"
        title={formatUTC(table.updated_at)}
      >
        {formatRelativeUpdated(table.updated_at)}
      </td>
      <td
        className="py-2 align-middle"
        onClick={(e) => e.stopPropagation()}
        onDoubleClick={(e) => e.stopPropagation()}
      >
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              type="button"
              onClick={(e) => e.stopPropagation()}
              onDoubleClick={(e) => e.stopPropagation()}
              className="w-[24px] h-[24px] flex items-center justify-center rounded text-muted-foreground hover:text-foreground hover:bg-foreground/5 opacity-0 group-hover:opacity-100 focus-visible:opacity-100 data-[state=open]:opacity-100 transition-opacity"
              aria-label="Row actions"
            >
              <MoreHorizontal className="w-3.5 h-3.5" strokeWidth={1.5} />
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onClick={onOpen}>
              <ChevronRight className="w-3.5 h-3.5 mr-2" strokeWidth={1.5} />
              Open
            </DropdownMenuItem>
            {canReplace && (
              <DropdownMenuItem onClick={onReplace}>
                <RefreshCw className="w-3.5 h-3.5 mr-2" strokeWidth={1.5} />
                Replace data
              </DropdownMenuItem>
            )}
            {canDelete && (
              <DropdownMenuItem
                onClick={onDelete}
                className="text-destructive focus:text-destructive focus:bg-destructive/10"
              >
                <Trash2 className="w-3.5 h-3.5 mr-2" strokeWidth={1.5} />
                Delete
              </DropdownMenuItem>
            )}
          </DropdownMenuContent>
        </DropdownMenu>
      </td>
    </tr>
  );
}

function formatRelativeUpdated(iso: string): string {
  // Mockup uses "2h" / "Apr 19, 14:22" — keep it short. Full UTC available
  // on hover via title (caller can wrap in <Tooltip>); for now we render
  // the short ISO date to match the table density.
  const d = new Date(iso);
  if (isNaN(d.getTime())) return formatUTC(iso);
  const now = new Date();
  const diffMs = now.getTime() - d.getTime();
  const diffMin = Math.round(diffMs / 60000);
  if (diffMin < 1) return 'just now';
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffH = Math.round(diffMin / 60);
  if (diffH < 24) return `${diffH}h ago`;
  const diffD = Math.round(diffH / 24);
  if (diffD < 30) return `${diffD}d ago`;
  return d.toISOString().slice(0, 10);
}

export default LookupTables;
