// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Audit Log Page
 *
 * Requirements: 11.6
 * - Query audit logs with filters
 * - Export functionality
 *
 * Density pass (NAN-543): redesign density — 10-11px mono row meta,
 * 24-28px rows, no shadows, no rounded-2xl, no Card wrappers where plain
 * bordered divs suffice.
 */

import { useState, useEffect, useMemo } from 'react';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useSearchParams } from 'react-router-dom';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import { auditFiltersFromSearch, auditFiltersToSearch, sameAuditUrlFilters } from '@/lib/audit-filters';
import { auditActorLabel } from '@/lib/audit-feed';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
// Badge not used in redesign pass
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { PageHeader } from '@/components/ui/page-header';
import { SqlAsNpl } from '@/components/search/SqlAsNpl';
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from '@/components/ui/popover';
import {
  FileText,
  Search,
  Download,
  Filter,
  ChevronLeft,
  ChevronRight,
  CircleCheck,
  XCircle,
  User,
  Globe,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useToast } from '@/hooks/use-toast';
import { api, AuditLogEntry, AuditLogQuery } from '@/lib/api';
import { normalizeAuditTimestampUtc, toDateTimeLocalUtc } from '@/lib/api/audit';
import { formatUTC } from '@/lib/date-utils';
import { cn } from '@/lib/utils';
import { auditCsv } from '@/lib/audit-csv';
import { ALL_FILTER, AUDIT_SEARCH_DEBOUNCE_MS, AUDIT_SOURCES, auditActionOptions } from '@/lib/audit-actions';
import { Term } from '@/components/ui/term';
import { InputGroup } from '@/components/ui/input-group';

function getActionTone(action: string): string {
  if (action.includes('deleted') || action.includes('failed') || action.includes('removed')) {
    return 'text-destructive';
  }
  if (action.includes('terminated') || action.includes('disabled')) {
    return 'text-warning';
  }
  return 'text-foreground';
}

function formatAction(action: string): string {
  return action
    .replace(/[._]/g, ' ')
    .replace(/\b\w/g, c => c.toUpperCase());
}


// Content component for use in tabbed Access Control page
export function AuditLogContent() {
  useDocumentTitle('Audit Log');
  const { toast } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  // Data state
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [degradedReason, setDegradedReason] = useState<string | null>(null);
  const [truncationWarnings, setTruncationWarnings] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  // Full-page spinner only before the first answer: afterwards a refetch
  // (e.g. each search keystroke) must not unmount the search box.
  const [loadedOnce, setLoadedOnce] = useState(false);
  const [serverExporting, setServerExporting] = useState(false);

  // Filter state
  // NAN-4480: action / source / resource_type round-trip through the URL so a
  // filtered view is a shareable deep link (other params, e.g. `tab`, kept).
  const [filters, setFilters] = useState<AuditLogQuery>(() => auditFiltersFromSearch(searchParams));
  useEffect(() => {
    const next = auditFiltersFromSearch(searchParams);
    setFilters((current) => (sameAuditUrlFilters(current, next) ? current : { ...current, action: next.action, source: next.source, resource_type: next.resource_type, offset: 0 }));
  }, [searchParams]);
  useEffect(() => {
    if (sameAuditUrlFilters(filters, auditFiltersFromSearch(searchParams))) return;
    setSearchParams((current) => auditFiltersToSearch(current, filters), { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters.action, filters.source, filters.resource_type]);
  // NAN-5308: the search box is a server-side filter (`q`), so it covers every
  // matching row and the pagination total, not just the loaded page.
  const [searchQuery, setSearchQuery] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => {
      const q = searchQuery.trim() || undefined;
      setFilters(prev => {
        if (prev.q === q) return prev;
        const next: AuditLogQuery = { ...prev, offset: 0 };
        if (q) next.q = q; else delete next.q;
        return next;
      });
    }, AUDIT_SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [searchQuery]);
  const [filterOpen, setFilterOpen] = useState(false);
  const [recordedActions, setRecordedActions] = useState<string[]>([]);
  useEffect(() => {
    let cancelled = false;
    api.getAuditActions()
      .then(actions => { if (!cancelled && Array.isArray(actions)) setRecordedActions(actions); })
      .catch(() => { /* fall back to the labelled list */ });
    return () => { cancelled = true; };
  }, []);
  const actionOptions = useMemo(
    () => auditActionOptions(recordedActions, filters.action),
    [recordedActions, filters.action],
  );

  // Detail dialog state
  const [selectedLog, setSelectedLog] = useState<AuditLogEntry | null>(null);
  const [detailDialogOpen, setDetailDialogOpen] = useState(false);

  const pivtActions = useMemo(
    () => [
      definePivtAction<{ query?: string; action?: string; resource_type?: string }>({
        name: 'audit.filter',
        description: 'Filter the audit log by search query, action, or resource type (empty string clears a filter).',
        params: {
          query: { type: 'string', description: 'Search text', maxLength: 200 },
          action: { type: 'string', description: 'Audit action filter', maxLength: 100 },
          resource_type: { type: 'string', description: 'Resource type filter', maxLength: 100 },
        },
        permission: 'audit:view',
        mutates: false,
        run: async (p) => {
          if (p.query !== undefined) setSearchQuery(p.query);
          if (p.action !== undefined || p.resource_type !== undefined) {
            setFilters((prev) => ({
              ...prev,
              offset: 0,
              ...(p.action !== undefined ? { action: p.action || undefined } : {}),
              ...(p.resource_type !== undefined ? { resource_type: p.resource_type || undefined } : {}),
            }));
          }
          return { summary: 'Updated audit log filters' };
        },
      }),
    ],
    [],
  );

  usePivtPage({
    icon: 'Shield',
    getContext: () => ({
      pageKey: 'settings',
      title: 'Audit Log',
      facts: [
        { label: 'matching', value: `${total.toLocaleString()} entries (showing ${logs.length})` },
        ...(filters.action ? [{ label: 'action', value: filters.action }] : []),
        ...(filters.resource_type ? [{ label: 'resource', value: filters.resource_type }] : []),
        ...(degradedReason ? [{ label: 'status', value: degradedReason }] : []),
      ],
      data: {
        filters: {
          q: filters.q ?? null,
          action: filters.action ?? null,
          source: filters.source ?? null,
          resource_type: filters.resource_type ?? null,
        },
        total,
        degraded_reason: degradedReason,
        entries: logs.slice(0, 15).map((ev) => ({
          id: ev.id,
          timestamp: ev.timestamp,
          actor: auditActorLabel(ev),
          action: ev.action ?? null,
          resource_type: ev.resource_type ?? null,
          resource_name: ev.resource_name ?? null,
          success: ev.success,
          message: ev.message ? ev.message.slice(0, 160) : null,
        })),
      },
    }),
    actions: pivtActions,
    suggestions: [
      'Summarize recent failed or high-impact admin actions',
      'Who recently changed roles, rules, or API keys?',
    ],
  });

  const fetchData = async () => {
    setLoading(true);
    try {
      const response = await api.queryAuditLogs(filters);
      setLogs(response.logs);
      setTotal(response.total);
      setDegradedReason(response.degraded ? (response.degraded_reason ?? 'Audit store degraded') : null);
      const warnings = response.warnings?.filter(Boolean) ?? [];
      setTruncationWarnings(
        warnings.length > 0
          ? warnings
          : response.truncated
            ? ['Scan limit reached; narrow the time range or add filters to see all matching audit logs.']
            : [],
      );
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to load audit logs',
        variant: 'destructive',
      });
    } finally {
      setLoading(false);
      setLoadedOnce(true);
    }
  };

  useEffect(() => {
    fetchData();
  }, [filters]);


  const handleFilterChange = (key: keyof AuditLogQuery, value: string) => {
    const normalized =
      key === 'start_time' || key === 'end_time'
        ? normalizeAuditTimestampUtc(value)
        : value.trim() || undefined;
    setFilters(prev => {
      const next: AuditLogQuery = { ...prev, offset: 0 };
      if (normalized) {
        (next as Record<string, unknown>)[key] = normalized;
      } else {
        delete next[key];
      }
      return next;
    });
  };

  const handlePageChange = (direction: 'prev' | 'next') => {
    const limit = filters.limit || 50;
    const currentOffset = filters.offset || 0;
    if (direction === 'prev' && currentOffset > 0) {
      setFilters(prev => ({ ...prev, offset: Math.max(0, currentOffset - limit) }));
    } else if (direction === 'next' && currentOffset + limit < total) {
      setFilters(prev => ({ ...prev, offset: currentOffset + limit }));
    }
  };

  const handleExport = async () => {
    try {
      // Exactly the rows on screen, formula-neutralized.
      const csv = auditCsv(logs);
      const blob = new Blob([csv], { type: 'text/csv' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `audit-log-${new Date().toISOString().split('T')[0]}.csv`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      toast({ title: 'Export complete', description: 'Audit log has been exported to CSV.' });
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to export audit log',
        variant: 'destructive',
      });
    }
  };

  const handleExportAll = async () => {
    setServerExporting(true);
    try {
      // The search box is debounced into `filters.q`; export what the box says
      // NOW, or a click inside the debounce window exports every row instead of
      // the searched ones (NAN-5333).
      const matchingFilters = { ...filters };
      delete matchingFilters.offset;
      delete matchingFilters.q;
      const q = searchQuery.trim();
      const download = await api.exportAuditLogs({
        ...matchingFilters,
        ...(q ? { q } : {}),
        limit: 100_000,
        format: 'csv',
      });
      const url = URL.createObjectURL(download.blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = download.filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      toast({
        title: 'Export complete',
        description: 'Downloaded up to 100,000 matching audit rows.',
      });
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to export all audit logs',
        variant: 'destructive',
      });
    } finally {
      setServerExporting(false);
    }
  };

  const handleViewDetails = (log: AuditLogEntry) => {
    setSelectedLog(log);
    setDetailDialogOpen(true);
  };

  const limit = filters.limit || 50;
  const offset = filters.offset || 0;
  const currentPage = Math.floor(offset / limit) + 1;
  const totalPages = Math.ceil(total / limit);
  const hasActiveFilters = !!(
    filters.action ||
    filters.source ||
    filters.resource_type ||
    filters.start_time ||
    filters.end_time ||
    filters.exclude_routine
  );

  if (loading && !loadedOnce) {
    return (
      <div className="flex items-center justify-center py-12">
        <LoadingIcon className="w-6 h-6 text-muted-foreground" />
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex items-center gap-2">
        <InputGroup icon={Search} className="flex-1 max-w-sm">
          <Input
            placeholder="Search logs…"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="h-7 text-[12px] border-border bg-card"
          />
        </InputGroup>
        <Popover open={filterOpen} onOpenChange={setFilterOpen}>
          <PopoverTrigger asChild>
            <Button variant="outline" size="sm" className={cn('h-8 text-[12px] px-2.5 gap-1.5 border-border', hasActiveFilters && 'border-primary text-primary')}>
              <Filter className="w-3 h-3" />
              Filters
              {hasActiveFilters && (
                <span className="font-mono text-[11px] bg-primary/15 text-primary px-1 rounded">Active</span>
              )}
            </Button>
          </PopoverTrigger>
          <PopoverContent className="w-72 bg-card border-border p-4" align="end">
            <div className="space-y-3">
              <div className="space-y-1.5">
                <label className="text-[11px] text-muted-foreground">Action</label>
                <Select
                  value={filters.action || ALL_FILTER}
                  onValueChange={(value) => handleFilterChange('action', value === ALL_FILTER ? '' : value)}
                >
                  <SelectTrigger className="h-8 text-[12px] border-border">
                    <SelectValue placeholder="All Actions" />
                  </SelectTrigger>
                  <SelectContent>
                    {actionOptions.map((action) => (
                      <SelectItem key={action.value} value={action.value}>
                        {action.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <label className="text-[11px] text-muted-foreground">Source</label>
                <Select
                  value={filters.source || ALL_FILTER}
                  onValueChange={(value) => handleFilterChange('source', value === ALL_FILTER ? '' : value)}
                >
                  <SelectTrigger className="h-8 text-[12px] border-border">
                    <SelectValue placeholder="All Sources" />
                  </SelectTrigger>
                  <SelectContent>
                    {AUDIT_SOURCES.map((source) => (
                      <SelectItem key={source.value} value={source.value}>
                        {source.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <label htmlFor="audit-resource-type" className="text-[11px] text-muted-foreground">Resource Type</label>
                <div className="flex items-center gap-1.5">
                  <Input
                    id="audit-resource-type"
                    placeholder="e.g. api_key, inputlookup, log_source"
                    value={filters.resource_type || ''}
                    onChange={(e) => handleFilterChange('resource_type', e.target.value)}
                    className="h-8 text-[12px] border-border font-mono"
                  />
                  {filters.resource_type && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      aria-label="Clear resource type"
                      className="h-8 px-2 text-[11px]"
                      onClick={() => handleFilterChange('resource_type', '')}
                    >
                      Clear
                    </Button>
                  )}
                </div>
              </div>
              <div className="space-y-1.5">
                <label htmlFor="audit-start-time" className="text-[11px] text-muted-foreground">Start Time (UTC)</label>
                <Input
                  id="audit-start-time"
                  type="datetime-local"
                  value={toDateTimeLocalUtc(filters.start_time)}
                  onChange={(e) => handleFilterChange('start_time', e.target.value)}
                  className="h-8 text-[12px] border-border font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="audit-end-time" className="text-[11px] text-muted-foreground">End Time (UTC)</label>
                <Input
                  id="audit-end-time"
                  type="datetime-local"
                  value={toDateTimeLocalUtc(filters.end_time)}
                  onChange={(e) => handleFilterChange('end_time', e.target.value)}
                  className="h-8 text-[12px] border-border font-mono"
                />
              </div>
              <label className="flex items-start gap-2 pt-1 cursor-pointer select-none">
                <Checkbox
                  id="audit-exclude-routine"
                  checked={Boolean(filters.exclude_routine)}
                  onCheckedChange={(checked) =>
                    setFilters((prev) => {
                      const next: AuditLogQuery = { ...prev, offset: 0 };
                      if (checked === true) next.exclude_routine = true;
                      else delete next.exclude_routine;
                      return next;
                    })
                  }
                  className="mt-0.5 h-3.5 w-3.5"
                />
                <span className="text-[11.5px] leading-snug text-foreground">
                  Hide routine access
                  <span className="block text-[10.5px] text-muted-foreground">
                    Omits successful API key auth and session refreshes from this view; compliance &ldquo;Export all&rdquo; still includes all rows.
                  </span>
                </span>
              </label>
              <Button
                variant="outline"
                size="sm"
                className="w-full h-8 text-[12px] px-2.5 border-border"
                onClick={() => {
                  // Keep the free-text search; it has its own box.
                  setFilters(prev => (prev.q ? { limit: 50, offset: 0, q: prev.q } : { limit: 50, offset: 0 }));
                  setFilterOpen(false);
                }}
              >
                Clear filters
              </Button>
            </div>
          </PopoverContent>
        </Popover>
        <Button
          onClick={handleExport}
          variant="outline"
          size="sm"
          className="h-8 text-[12px] px-2.5 gap-1.5 border-border ml-auto"
        >
          <Download className="w-3 h-3" />
          Export CSV
        </Button>
        <Button
          onClick={handleExportAll}
          disabled={serverExporting}
          variant="outline"
          size="sm"
          className="h-8 text-[12px] px-2.5 gap-1.5 border-border"
          title={
            filters.exclude_routine
              ? 'Export always includes routine access events (active search, action, source, and time filters still apply; up to 100,000 rows)'
              : 'Export all matching audit rows, search included (up to 100,000)'
          }
          data-testid="audit-export-all-btn"
        >
          {serverExporting ? <LoadingIcon className="w-3 h-3" /> : <Download className="w-3 h-3" />}
          {serverExporting
            ? 'Exporting…'
            : filters.exclude_routine
              ? 'Export all (full trail)'
              : 'Export all'}
        </Button>
        {serverExporting && (
          <span role="status" className="font-mono text-[11px] text-muted-foreground">
            Exporting up to 100,000 matching rows…
          </span>
        )}
      </div>

      {degradedReason && (
        <div role="status" className="rounded-md border border-warning/30 bg-warning/10 px-3 py-2 text-[12px] text-foreground">
          <span className="font-medium">Partial audit view.</span>{' '}
          The event database is not answering, so only the most important events are shown: sign-ins, <Term id="mfa">MFA</Term>, API keys and credentials.
          <div className="mt-0.5 font-mono text-[11px] text-muted-foreground break-all">{degradedReason}</div>
        </div>
      )}

      {truncationWarnings.length > 0 && (
        <div role="status" data-testid="audit-truncation-warning" className="rounded-md border border-warning/30 bg-warning/10 px-3 py-2 text-[12px] text-foreground">
          <span className="font-medium">Audit scan capped.</span>{' '}
          Showing partial results. Narrow the time range or filters to inspect every event.
          <div className="mt-0.5 font-mono text-[11px] text-muted-foreground break-all">
            {truncationWarnings.join(', ')}
          </div>
        </div>
      )}

      {/* Table */}
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr className="border-b border-border">
              {/* NAN-5329: one-line rows — timestamp never wraps, actor gets the width. */}
              <th className="text-left px-3 py-2 text-[11.5px] font-medium text-muted-foreground w-48 whitespace-nowrap">Timestamp</th>
              <th className="text-left px-3 py-2 text-[11.5px] font-medium text-muted-foreground w-56">Actor</th>
              <th className="text-left px-3 py-2 text-[11.5px] font-medium text-muted-foreground w-24">Source</th>
              <th className="text-left px-3 py-2 text-[11.5px] font-medium text-muted-foreground">Action</th>
              <th className="text-left px-3 py-2 text-[11.5px] font-medium text-muted-foreground">Resource</th>
              <th className="text-left px-3 py-2 text-[11.5px] font-medium text-muted-foreground w-28">IP Address</th>
              <th className="text-left px-3 py-2 text-[11.5px] font-medium text-muted-foreground w-12"></th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border/60">
            {logs.length === 0 ? (
              <tr>
                <td colSpan={7} className="text-center text-[12px] text-muted-foreground py-10">
                  No audit logs found
                </td>
              </tr>
            ) : (
              logs.map((log) => (
                <tr
                  key={log.id}
                  className="hover:bg-card/50 cursor-pointer transition-colors"
                  onClick={() => handleViewDetails(log)}
                >
                  <td className="px-3 py-1 whitespace-nowrap">
                    <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                      {formatUTC(log.timestamp)}
                    </span>
                  </td>
                  <td className="px-3 py-1">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <User className="w-3 h-3 text-muted-foreground shrink-0" />
                      <span className="font-mono text-[11px] text-foreground truncate max-w-[200px]" title={auditActorLabel(log)}>
                        {auditActorLabel(log)}
                      </span>
                    </div>
                  </td>
                  <td className="px-3 py-1 whitespace-nowrap">
                    {log.source && (
                      <span className="font-mono text-[11.5px] text-muted-foreground">
                        {log.source}
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-1 whitespace-nowrap">
                    {log.action && (
                      <span className={cn('text-[11.5px] font-medium', getActionTone(log.action))}>
                        {formatAction(log.action)}
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-1 max-w-[320px] truncate whitespace-nowrap" title={[log.resource_type, log.resource_name ?? log.resource_id].filter(Boolean).join(' ')}>
                    {log.resource_type && (
                      <span className="text-[11px] text-muted-foreground">
                        {log.resource_type}
                        {log.resource_name ? (
                          <span className="text-foreground ml-1 font-mono text-[11px]">{log.resource_name}</span>
                        ) : log.resource_id ? (
                          <span className="text-muted-foreground ml-1 font-mono text-[11px]">
                            ({log.resource_id.slice(0, 8)}…)
                          </span>
                        ) : null}
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-1 whitespace-nowrap">
                    {log.ip_address && (
                      <div className="flex items-center gap-1">
                        <Globe className="w-3 h-3 text-muted-foreground shrink-0" />
                        <span className="font-mono text-[11px] text-muted-foreground">{log.ip_address}</span>
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-1 whitespace-nowrap">
                    {log.success ? (
                      <CircleCheck className="w-3.5 h-3.5 text-success" />
                    ) : (
                      <XCircle className="w-3.5 h-3.5 text-destructive" />
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>

        {/* Pagination */}
        {total > limit && (
          <div className="flex items-center justify-between px-3 py-2 border-t border-border">
            <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
              {offset + 1}–{Math.min(offset + limit, total)} of {total}
            </span>
            <div className="flex items-center gap-1">
              <Button
                variant="outline"
                size="sm"
                onClick={() => handlePageChange('prev')}
                disabled={offset === 0}
                className="h-7 w-7 p-0 border-border"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </Button>
              <span className="font-mono text-[11px] text-muted-foreground tabular-nums px-2">
                {currentPage}/{totalPages}
              </span>
              <Button
                variant="outline"
                size="sm"
                onClick={() => handlePageChange('next')}
                disabled={offset + limit >= total}
                className="h-7 w-7 p-0 border-border"
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </Button>
            </div>
          </div>
        )}
      </div>

      {/* Detail Dialog */}
      <DetailSheet
        open={detailDialogOpen}
        onOpenChange={setDetailDialogOpen}
        size="md"
        breadcrumb={['Settings', 'Audit log']}
        icon={<FileText className="w-4 h-4 text-primary" strokeWidth={1.5} />}
        title="Audit Event"
        meta={
          selectedLog && (
            <>
              <span title="Event ID">{selectedLog.id}</span>
              <span title="Timestamp">{formatUTC(selectedLog.timestamp)}</span>
              <span title="Actor">{auditActorLabel(selectedLog)}</span>
            </>
          )
        }
      >
        {selectedLog && (
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <p className="text-[11px] text-muted-foreground mb-0.5">Timestamp</p>
                <p className="font-mono text-[11px] text-foreground">{formatUTC(selectedLog.timestamp)}</p>
              </div>
              <div>
                <p className="text-[11px] text-muted-foreground mb-0.5">Status</p>
                <p className="flex items-center gap-1.5">
                  {selectedLog.success ? (
                    <>
                      <CircleCheck className="w-3.5 h-3.5 text-success" />
                      <span className="text-[11px] text-success">Success</span>
                    </>
                  ) : (
                    <>
                      <XCircle className="w-3.5 h-3.5 text-destructive" />
                      <span className="text-[11px] text-destructive">Failed</span>
                    </>
                  )}
                </p>
              </div>
              <div>
                <p className="text-[11px] text-muted-foreground mb-0.5">Actor</p>
                <p className="font-mono text-[11px] text-foreground">{auditActorLabel(selectedLog)}</p>
              </div>
              {(selectedLog.api_key_name || selectedLog.api_key_id) && (
                <div>
                  <p className="text-[11px] text-muted-foreground mb-0.5">API key</p>
                  <p className="font-mono text-[11px] text-foreground">
                    {selectedLog.api_key_name || selectedLog.api_key_id}
                    {selectedLog.api_key_name && selectedLog.api_key_id && (
                      <span className="ml-2 text-muted-foreground">{selectedLog.api_key_id}</span>
                    )}
                  </p>
                </div>
              )}
              {selectedLog.source && (
                <div>
                  <p className="text-[11px] text-muted-foreground mb-0.5">Source</p>
                  <p className="font-mono text-[11.5px] text-foreground">{selectedLog.source}</p>
                </div>
              )}
            </div>
            {selectedLog.action && (
              <div>
                <p className="text-[11px] text-muted-foreground mb-1">Action</p>
                <span className={cn('text-[11.5px] font-medium', getActionTone(selectedLog.action))}>
                  {formatAction(selectedLog.action)}
                </span>
              </div>
            )}
            {selectedLog.resource_type && (
              <div>
                <p className="text-[11px] text-muted-foreground mb-0.5">Resource</p>
                <p className="text-[11px] text-foreground">
                  {selectedLog.resource_type}
                  {selectedLog.resource_name && (
                    <span className="font-mono ml-2">{selectedLog.resource_name}</span>
                  )}
                  {selectedLog.resource_id && (
                    <span className="font-mono text-[11px] text-muted-foreground ml-2">
                      {selectedLog.resource_id}
                    </span>
                  )}
                </p>
              </div>
            )}
            {selectedLog.ip_address && (
              <div>
                <p className="text-[11px] text-muted-foreground mb-0.5">IP Address</p>
                <p className="font-mono text-[11px] text-foreground">{selectedLog.ip_address}</p>
              </div>
            )}
            {selectedLog.message && (
              <div>
                <p className="text-[11px] text-muted-foreground mb-0.5">Message</p>
                <p className="text-[11.5px] text-foreground">{selectedLog.message}</p>
              </div>
            )}
            {/* NAN-5575: an Agent Lane query reads as nPL; the SQL stays in Details. */}
            {selectedLog.action?.startsWith('agentlane_query') && typeof selectedLog.details?.query === 'string' && (
              <div>
                <p className="text-[11px] text-muted-foreground mb-1">Query (<Term id="npl">nPL</Term>)</p>
                <SqlAsNpl sql={selectedLog.details.query} />
              </div>
            )}
            {selectedLog.details && Object.keys(selectedLog.details).length > 0 && (
              <div>
                <p className="text-[11px] text-muted-foreground mb-1">Details</p>
                <pre className="rounded-md bg-muted/40 p-3 font-mono text-[11px] text-foreground overflow-x-auto">
                  {JSON.stringify(selectedLog.details, null, 2)}
                </pre>
              </div>
            )}
          </div>
        )}
      </DetailSheet>
    </div>
  );
}


// Standalone page wrapper for backward compatibility
export function AuditLogPage() {
  return (
    <div className="w-full px-6 pt-5 pb-6">
      <PageHeader
        className="mb-5"
        title={<Term id="audit-log">Audit Log</Term>}
        description="Who did what in nano: sign-ins, detections, configuration, and admin changes."
      />
      <AuditLogContent />
    </div>
  );
}
