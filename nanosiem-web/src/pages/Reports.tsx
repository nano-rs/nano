// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Reports (NAN-1793)
 *
 * Scheduled report definitions — a saved SEARCH query or a DASHBOARD run on a
 * cron to generate downloadable artifacts (CSV/HTML). Each definition expands to
 * its run history; each run expands to its downloadable artifacts.
 *
 * Open rows, status as text, machine values in mono.
 */

import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  ChevronDown,
  ChevronRight,
  Download,
  MoreHorizontal,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { Button } from '@/components/ui/button';
import { PageHeader } from '@/components/ui/page-header';
import { Switch } from '@/components/ui/switch';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { ScheduleReportDialog } from '@/components/reports/ScheduleReportDialog';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { api } from '@/lib/api';
import { formatUTC } from '@/lib/date-utils';
import type { ReportArtifactMeta, ReportDefinition, ReportRun } from '@/lib/api';
import { Term } from '@/components/ui/term';
import { FilterTabs } from '@/components/ui/filter-tabs';
import { LoadErrorBanner } from '@/components/ui/load-error-banner';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { Empty } from '@/components/ui/empty';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';

type FilterTab = 'mine' | 'all';

const STATUS_TONE: Record<string, StatusTone> = {
  success: 'success',
  failed: 'danger',
  running: 'info',
};

function RunStatus({ status }: { status?: string }) {
  return <StatusText tone={STATUS_TONE[status ?? ''] ?? 'neutral'}>{status || 'never'}</StatusText>;
}

function formatDuration(ms?: number): string {
  if (ms == null) return '-';
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function formatSchedule(cron: string): string {
  return cron;
}

/** Per-run row: expands to load artifacts (the runs list returns none). */
function RunRow({ run }: { run: ReportRun }) {
  const { toast } = useToast();
  const [expanded, setExpanded] = useState(false);
  const [artifacts, setArtifacts] = useState<ReportArtifactMeta[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  const toggle = async () => {
    const next = !expanded;
    setExpanded(next);
    if (next && run.status === 'success' && artifacts === null && !loading) {
      setLoading(true);
      try {
        const detail = await api.reports.getReportRun(run.id);
        setArtifacts(detail.artifacts);
      } catch (err) {
        toast({
          title: 'Error',
          description: err instanceof Error ? err.message : 'Failed to load run artifacts',
          variant: 'destructive',
        });
        setArtifacts([]);
      } finally {
        setLoading(false);
      }
    }
  };

  const handleDownload = async (a: ReportArtifactMeta) => {
    setDownloadingId(a.id);
    try {
      await api.reports.downloadArtifact(a.id, a.filename);
    } catch (err) {
      toast({
        title: 'Download failed',
        description: err instanceof Error ? err.message : 'Failed to download artifact',
        variant: 'destructive',
      });
    } finally {
      setDownloadingId(null);
    }
  };

  const canExpand = run.status === 'success' || Boolean(run.error);

  return (
    <>
      <TableRow
        interactive={canExpand}
        onClick={canExpand ? toggle : undefined}
      >
        <TableCell className="w-8">
          {canExpand ? (
            expanded ? (
              <ChevronDown className="w-3.5 h-3.5 text-muted-foreground" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5 text-muted-foreground/70" />
            )
          ) : null}
        </TableCell>
        <TableCell>
          <RunStatus status={run.status} />
        </TableCell>
        <TableCell mono className="text-[11px] text-muted-foreground">
          {formatUTC(run.started_at)}
        </TableCell>
        <TableCell mono className="text-[11px] text-muted-foreground">
          {formatDuration(run.duration_ms)}
        </TableCell>
        <TableCell mono className="text-[11px] text-foreground">
          {run.row_count != null ? run.row_count.toLocaleString() : '-'}
        </TableCell>
        <TableCell className="text-[11px] text-muted-foreground">
          {run.triggered_by}
        </TableCell>
        <TableCell>
          {(run.truncated || run.artifact_truncated) && (
            <span className="text-[11px] font-medium text-warning">truncated</span>
          )}
        </TableCell>
      </TableRow>
      {expanded && (
        <TableRow className="bg-foreground/[0.015] hover:bg-foreground/[0.015]">
          <TableCell />
          <TableCell colSpan={6} wrap className="py-2">
            {loading ? (
              <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
                <LoadingIcon variant="stripes" className="w-3.5 h-3.5" />
                Loading artifacts…
              </div>
            ) : run.error ? (
              <div className="text-[11px] text-destructive font-mono whitespace-pre-wrap break-words">
                {run.error}
              </div>
            ) : artifacts && artifacts.length > 0 ? (
              <div className="flex flex-wrap items-center gap-2">
                {artifacts.map((a) => (
                  <button
                    key={a.id}
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      handleDownload(a);
                    }}
                    disabled={downloadingId === a.id}
                    className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded border border-border bg-card hover:bg-foreground/5 text-[11px] text-foreground transition-colors disabled:opacity-50"
                    title={a.filename}
                  >
                    {downloadingId === a.id ? (
                      <LoadingIcon variant="stripes" className="w-3 h-3" />
                    ) : (
                      <Download className="w-3 h-3 text-muted-foreground" />
                    )}
                    <span className="text-[11px] font-medium">
                      {a.kind}
                    </span>
                    <span className="font-mono text-[11px] text-muted-foreground/70 tabular-nums">
                      {formatBytes(a.size_bytes)}
                    </span>
                  </button>
                ))}
              </div>
            ) : (
              <div className="text-[11px] text-muted-foreground">
                No <Term id="report-artifact">artifacts</Term> for this run.
              </div>
            )}
          </TableCell>
        </TableRow>
      )}
    </>
  );
}

/** Run history for a definition — loaded on expand and refreshed on demand. */
function ReportRunHistory({ reportId, refreshKey }: { reportId: string; refreshKey: number }) {
  const { toast } = useToast();
  const [runs, setRuns] = useState<ReportRun[] | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    setLoading(true);
    api.reports
      .getReportRuns(reportId)
      .then((r) => {
        if (active) setRuns(r);
      })
      .catch((err) => {
        if (active) {
          toast({
            title: 'Error',
            description: err instanceof Error ? err.message : 'Failed to load run history',
            variant: 'destructive',
          });
          setRuns([]);
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [reportId, refreshKey, toast]);

  if (loading) {
    return (
      <div className="flex items-center gap-2 px-4 py-4 text-[11px] text-muted-foreground">
        <LoadingIcon variant="stripes" className="w-3.5 h-3.5" />
        Loading run history…
      </div>
    );
  }

  if (!runs || runs.length === 0) {
    return (
      <div className="px-4 py-4 text-[11.5px] text-muted-foreground">
        No runs yet. Trigger one with <span className="text-foreground">Run now</span>.
      </div>
    );
  }

  return (
    <div className="pb-3 pl-9">
      <Table density="compact">
        <TableHeader>
          <TableRow>
            <TableHead className="w-8" />
            <TableHead className="w-24">Status</TableHead>
            <TableHead className="w-56">Started</TableHead>
            <TableHead className="w-24">Duration</TableHead>
            <TableHead className="w-24">Rows</TableHead>
            <TableHead className="w-24">Trigger</TableHead>
            <TableHead>Flags</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {runs.map((run) => (
            <RunRow key={run.id} run={run} />
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

export function Reports() {
  useDocumentTitle('Reports');
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const [searchParams] = useSearchParams();
  const isAdmin = hasPermission('settings:system');
  const canExecuteSearch = hasPermission('search:execute');
  const canViewDashboards = hasPermission('dashboards:view');
  const canManageReport = (r: ReportDefinition) =>
    canExecuteSearch && (r.source_type !== 'dashboard' || canViewDashboards);
  const targetReportId = searchParams.get('report');

  const [filter, setFilter] = useState<FilterTab>('mine');
  const [reports, setReports] = useState<ReportDefinition[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(targetReportId);
  const [runHistoryRefreshKey, setRunHistoryRefreshKey] = useState(0);
  const [busyId, setBusyId] = useState<string | null>(null);
  const triedAdminAllFallbackRef = useRef<string | null>(null);
  const pendingTimersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());

  const [createOpen, setCreateOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<ReportDefinition | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ReportDefinition | null>(null);
  const [deleting, setDeleting] = useState(false);

  const expandedReport = expandedId ? reports.find((r) => r.id === expandedId) ?? null : null;
  usePivtPage({
    icon: 'BookOpen',
    getContext: () => ({
      pageKey: 'reports',
      title: expandedReport ? `Report · ${expandedReport.name}` : 'Scheduled Reports',
      entity: expandedReport ? { kind: 'report', id: expandedReport.id, name: expandedReport.name } : undefined,
      facts: [
        { label: 'scope', value: filter },
        { label: 'reports', value: `${reports.length} (${reports.filter((r) => r.enabled).length} enabled)` },
        ...(expandedReport ? [{ label: 'expanded', value: `${expandedReport.name} · ${expandedReport.last_run_status ?? 'never'}` }] : []),
      ],
      data: {
        filter,
        counts: { total: reports.length, enabled: reports.filter((r) => r.enabled).length, failed: reports.filter((r) => r.last_run_status === 'failed').length },
        reports: reports.slice(0, 15).map((r) => ({
          id: r.id,
          name: r.name,
          source_type: r.source_type,
          enabled: r.enabled,
          cron_expression: r.cron_expression,
          last_run_status: r.last_run_status ?? null,
          last_run_at: r.last_run_at ?? null,
        })),
      },
    }),
    suggestions: ['Which scheduled reports failed recently?', 'Summarize my active report schedules'],
  });

  useEffect(() => {
    const timers = pendingTimersRef.current;
    return () => {
      timers.forEach((t) => clearTimeout(t));
      timers.clear();
    };
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const rs = await api.reports.listReports(filter);
      setReports(rs);
      setError(null);
      setRunHistoryRefreshKey((k) => k + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load reports');
    } finally {
      setLoading(false);
    }
  }, [filter]);

  useEffect(() => {
    load();
  }, [load]);

  // Auto-expand deep-linked report (?report=<id>); if an admin followed a link
  // for another user's report while on the 'mine' tab, switch to 'all' once.
  useEffect(() => {
    if (!targetReportId || loading) return;
    const found = reports.some((r) => r.id === targetReportId);
    if (found) {
      setExpandedId(targetReportId);
      return;
    }
    if (isAdmin && filter === 'mine' && triedAdminAllFallbackRef.current !== targetReportId) {
      triedAdminAllFallbackRef.current = targetReportId;
      setFilter('all');
    }
  }, [targetReportId, loading, reports, isAdmin, filter]);

  const handleRunNow = async (r: ReportDefinition) => {
    setBusyId(r.id);
    try {
      await api.reports.runReport(r.id);
      toast({ title: 'Run started', description: `"${r.name}" is generating a report.` });
      // Give the backend a moment to record the run before refetching both
      // definition status and expanded run history.
      const timer = setTimeout(() => {
        pendingTimersRef.current.delete(timer);
        void load();
      }, 1500);
      pendingTimersRef.current.add(timer);
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to trigger run',
        variant: 'destructive',
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleEnabled = async (r: ReportDefinition) => {
    setBusyId(r.id);
    try {
      await api.reports.updateReport(r.id, { enabled: !r.enabled });
      toast({
        title: r.enabled ? 'Report disabled' : 'Report enabled',
        description: `"${r.name}" is now ${r.enabled ? 'paused' : 'active'}.`,
      });
      load();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to update report',
        variant: 'destructive',
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.reports.deleteReport(deleteTarget.id);
      toast({ title: 'Report deleted', description: `"${deleteTarget.name}" was deleted.` });
      setDeleteTarget(null);
      if (expandedId === deleteTarget.id) setExpandedId(null);
      load();
    } catch (err) {
      toast({
        title: 'Error',
        description: err instanceof Error ? err.message : 'Failed to delete report',
        variant: 'destructive',
      });
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="flex w-full flex-col gap-4 px-6 pt-5 pb-6">
      {/* Page header */}
      <PageHeader
        title={<Term id="scheduled-report">Reports</Term>}
        description="Schedule recurring CSV and HTML exports from saved searches and dashboards."
        actions={
          <>
            <Button variant="outline" size="sm" className="h-8" onClick={() => load()}>
              <RefreshCw className="w-[12px] h-[12px]" />
              Refresh
            </Button>
            {canExecuteSearch && (
              <Button size="sm" className="h-8" onClick={() => setCreateOpen(true)}>
                <Plus className="w-[12px] h-[12px]" />
                New report
              </Button>
            )}
          </>
        }
      />

      {/* Filter tabs (All is admin-only) */}
      {isAdmin && (
        <div className="flex items-center gap-3 flex-wrap">
          <FilterTabs
            aria-label="Reports shown"
            value={filter}
            onValueChange={setFilter}
            options={[
              { value: 'mine', label: 'My reports' },
              { value: 'all', label: 'All' },
            ]}
          />
        </div>
      )}

      {/* Body */}
      {loading ? (
        <div className="flex items-center justify-center py-16">
          <LoadingIcon variant="stripes" className="w-6 h-6 text-primary" />
        </div>
      ) : error ? (
        <LoadErrorBanner what="reports" error={error} onRetry={() => load()} />
      ) : reports.length === 0 ? (
        <Empty className="py-14" title="No scheduled reports yet">
          {canExecuteSearch && (
            <Button size="sm" className="h-8" onClick={() => setCreateOpen(true)}>
              <Plus className="w-[12px] h-[12px]" />
              New report
            </Button>
          )}
        </Empty>
      ) : (
        <Table density="comfortable" bleed>
          <TableHeader>
            <TableRow>
              <TableHead className="w-8" />
              <TableHead>Name</TableHead>
              <TableHead className="w-24">Source</TableHead>
              <TableHead className="w-40">Schedule</TableHead>
              <TableHead className="w-56">Last run</TableHead>
              <TableHead className="w-32">Owner</TableHead>
              <TableHead className="w-20">Enabled</TableHead>
              <TableHead className="w-24" aria-label="Actions" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {reports.map((r) => {
              const isExpanded = expandedId === r.id;
              const isHighlighted = targetReportId === r.id;
              const canManage = canManageReport(r);
              return (
                <Fragment key={r.id}>
                  <TableRow
                    interactive
                    selected={isHighlighted}
                    onClick={() => setExpandedId(isExpanded ? null : r.id)}
                  >
                    <TableCell className="w-8">
                      {isExpanded ? (
                        <ChevronDown className="w-3.5 h-3.5 text-muted-foreground" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5 text-muted-foreground/70" />
                      )}
                    </TableCell>
                    <TableCell>
                      <div className="text-[12.5px] text-foreground font-medium break-words">
                        {r.name}
                      </div>
                      <div className="font-mono text-[11px] text-muted-foreground/70">{r.id}</div>
                    </TableCell>
                    <TableCell>
                      <span className="text-[12px] text-muted-foreground">
                        {r.source_type}
                      </span>
                    </TableCell>
                    <TableCell mono className="text-[11px] text-foreground">
                      {formatSchedule(r.cron_expression)}
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <RunStatus status={r.last_run_status} />
                        {r.last_run_at && (
                          <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                            {formatUTC(r.last_run_at)}
                          </span>
                        )}
                      </div>
                      {r.last_run_error && (
                        <div
                          className="mt-1 truncate max-w-[240px] font-mono text-[11px] text-destructive"
                          title={r.last_run_error}
                        >
                          {r.last_run_error}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>
                      <span className="font-mono text-[11px] text-muted-foreground truncate max-w-[110px] inline-block align-bottom">
                        {r.owner_name || '-'}
                      </span>
                    </TableCell>
                    <TableCell onClick={(e) => e.stopPropagation()}>
                      <Switch
                        checked={r.enabled}
                        disabled={busyId === r.id || !canManage}
                        onCheckedChange={() => handleToggleEnabled(r)}
                        className="h-4 w-7"
                        aria-label={r.enabled ? 'Disable report' : 'Enable report'}
                      />
                    </TableCell>
                    <TableCell onClick={(e) => e.stopPropagation()}>
                      {canManage ? (
                        <div className="flex items-center gap-1 justify-end">
                          <button
                            type="button"
                            onClick={() => handleRunNow(r)}
                            disabled={busyId === r.id}
                            className="p-1 rounded hover:bg-foreground/10 text-muted-foreground hover:text-foreground disabled:opacity-50"
                            title="Run now"
                            aria-label="Run now"
                          >
                            {busyId === r.id ? (
                              <LoadingIcon variant="stripes" className="w-[13px] h-[13px]" />
                            ) : (
                              <Play className="w-[13px] h-[13px]" />
                            )}
                          </button>
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <button
                                type="button"
                                className="p-1 rounded hover:bg-foreground/10 text-muted-foreground hover:text-foreground"
                                aria-label="More actions"
                              >
                                <MoreHorizontal className="w-[13px] h-[13px]" strokeWidth={1.5} />
                              </button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end" className="bg-popover border-border">
                              <DropdownMenuItem
                                onClick={() => setEditTarget(r)} className="cursor-pointer"
                              >
                                <Pencil className="w-[12px] h-[12px] mr-2" />
                                Edit
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                onClick={() => handleToggleEnabled(r)} className="cursor-pointer"
                              >
                                <RefreshCw className="w-[12px] h-[12px] mr-2" />
                                {r.enabled ? 'Disable' : 'Enable'}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem
                                onClick={() => setDeleteTarget(r)} className="text-destructive focus:text-destructive focus:bg-destructive/10 cursor-pointer"
                              >
                                <Trash2 className="w-[12px] h-[12px] mr-2" />
                                Delete
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </div>
                      ) : null}
                    </TableCell>
                  </TableRow>
                  {isExpanded && (
                    <TableRow className="hover:bg-transparent">
                      <TableCell colSpan={8} className="p-0 first:pl-0 last:pr-0">
                        <ReportRunHistory reportId={r.id} refreshKey={runHistoryRefreshKey} />
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              );
            })}
          </TableBody>
        </Table>
      )}

      {/* Create dialog — SEARCH report (user types the query) */}
      <ScheduleReportDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        preset={{ source_type: 'search' }}
        onSaved={load}
      />

      {/* Edit dialog */}
      {editTarget && (
        <ScheduleReportDialog
          open={!!editTarget}
          onOpenChange={(o) => {
            if (!o) setEditTarget(null);
          }}
          preset={{
            source_type: editTarget.source_type,
            source_query: editTarget.source_query,
            source_dashboard_id: editTarget.source_dashboard_id,
          }}
          editing={editTarget}
          onSaved={load}
        />
      )}

      {/* Delete confirmation */}
      <ConfirmDialog
        open={!!deleteTarget}
        onOpenChange={(o) => {
          if (!o) setDeleteTarget(null);
        }}
        title="Delete report"
        description={
          <>
            Delete{' '}
            <span className="text-foreground font-medium">{deleteTarget?.name}</span> and all its runs
            and artifacts? This cannot be undone.
          </>
        }
        confirmLabel="Delete"
        variant="danger"
        loading={deleting}
        loadingLabel="Deleting"
        onConfirm={handleDelete}
      />
    </div>
  );
}
