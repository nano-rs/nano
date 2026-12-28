// SPDX-License-Identifier: AGPL-3.0-or-later

// SyntheticsTab (NAN-1538) — synthetic HTTP checks with uptime + latency.
//
// Ported from the design handoff (obs-rum.jsx · SyntheticsView + obs-charts2.jsx
// · UptimeBar) into nano's real app, wired to the live synthetics backend:
//   - api.observability.listSynthetics()  — checks + computed uptime/p50/history
//   - api.observability.createSynthetic() / updateSynthetic() / deleteSynthetic()
//
// The backend (PG defs + ClickHouse results) returns each check's `uptime_pct`,
// `p50_latency_ms`, and last-90-run `history` already merged on read; this
// surface presents them. Status is derived from uptime (>=99.9 up · >=99
// degraded · else down). The enabled toggle pauses/resumes probing via
// updateSynthetic.

import { useCallback, useEffect, useState, type FC } from 'react';
import { Plus, Pencil, Trash2 } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { api, ApiClientError } from '@/lib/api';
import type { SyntheticCheck, SyntheticCheckInput } from '@/lib/api/observability';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/switch';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { UptimeBar } from '@/components/observability/UptimeBar';
import { SyntheticEditorDialog } from '@/components/observability/SyntheticEditorDialog';
import { cn } from '@/lib/utils';
import { useAuth } from '@/contexts/AuthContext';
import type { ObservabilityTabProps } from '../types';
import { Term } from '@/components/ui/term';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { Notice } from '@/components/ui/notice';
import { Stat, StatStrip } from '@/components/ui/stat-strip';
import { Empty } from '@/components/ui/empty';

type SynStatus = 'up' | 'degraded' | 'down' | 'nodata';

const STATUS_TONE: Record<SynStatus, { tone: StatusTone; label: string }> = {
  up: { tone: 'success', label: 'Up' },
  degraded: { tone: 'warning', label: 'Degraded' },
  down: { tone: 'danger', label: 'Down' },
  nodata: { tone: 'neutral', label: 'No data' },
};

const SYN_COLS =
  'grid grid-cols-[minmax(220px,1.4fr)_90px_minmax(200px,1.6fr)_70px_70px_100px] gap-4 items-center';

// O33 (NAN-1721): the backend flags checks with zero recorded runs via
// `has_runs`. A brand-new check must NOT report 0% uptime rendered as a red
// pulsing "Down" (a phantom outage) — treat it as a neutral no-data state.
// Read the flag defensively until the shared SyntheticCheck api type carries it
// (Contract #3); when absent (older backend) assume the check has runs so
// existing behavior is preserved.
function hasRuns(c: SyntheticCheck): boolean {
  return (c as { has_runs?: boolean }).has_runs ?? true;
}

function statusOf(c: SyntheticCheck): SynStatus {
  if (!hasRuns(c)) return 'nodata';
  if (!c.enabled) return 'degraded';
  const u = c.uptime_pct ?? 0;
  if (u >= 99.9) return 'up';
  if (u >= 99) return 'degraded';
  return 'down';
}

const fmtMs = (v: number | null): string =>
  v == null ? '–' : v >= 1000 ? `${(v / 1000).toFixed(2)}s` : `${Math.round(v * 10) / 10}ms`;

const fmtUptime = (v: number | null): string => (v == null ? '–' : `${v.toFixed(2)}%`);

export const SyntheticsTab: FC<ObservabilityTabProps> = () => {
  const { hasPermission } = useAuth();
  const canManage = hasPermission('settings:system');
  const [checks, setChecks] = useState<SyntheticCheck[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [editorOpen, setEditorOpen] = useState(false);
  const [editing, setEditing] = useState<SyntheticCheck | null>(null);
  const [deleting, setDeleting] = useState<SyntheticCheck | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [togglingId, setTogglingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.observability.listSynthetics();
      setChecks(res.checks);
    } catch (e) {
      setError(e instanceof ApiClientError ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSubmit = useCallback(
    async (input: SyntheticCheckInput) => {
      if (editing != null) {
        await api.observability.updateSynthetic(editing.id, input);
      } else {
        await api.observability.createSynthetic(input);
      }
      await load();
    },
    [editing, load],
  );

  const handleDelete = useCallback(async () => {
    if (deleting == null) return;
    setDeleteBusy(true);
    setError(null);
    try {
      await api.observability.deleteSynthetic(deleting.id);
      setDeleting(null);
      await load();
    } catch (e) {
      setError(e instanceof ApiClientError ? e.message : e instanceof Error ? e.message : String(e));
    } finally {
      setDeleteBusy(false);
    }
  }, [deleting, load]);

  const handleToggle = useCallback(
    async (c: SyntheticCheck, enabled: boolean) => {
      setTogglingId(c.id);
      setError(null);
      try {
        await api.observability.updateSynthetic(c.id, { enabled });
        await load();
      } catch (e) {
        setError(e instanceof ApiClientError ? e.message : String(e));
      } finally {
        setTogglingId(null);
      }
    },
    [load],
  );

  const openCreate = () => {
    setEditing(null);
    setEditorOpen(true);
  };
  const openEdit = (c: SyntheticCheck) => {
    setEditing(c);
    setEditorOpen(true);
  };

  // Summary counts. A paused check is treated as degraded (not actively up);
  // a check with no recorded runs is neutral no-data (excluded from up/down).
  const up = checks.filter((c) => statusOf(c) === 'up').length;
  const degraded = checks.filter((c) => statusOf(c) === 'degraded').length;
  const down = checks.filter((c) => statusOf(c) === 'down').length;
  // Overall uptime averages only checks that actually recorded runs — a no-run
  // check has no uptime to contribute and must not drag the average toward 0%.
  const withRuns = checks.filter(hasRuns);
  const overall =
    withRuns.length > 0
      ? (withRuns.reduce((a, c) => a + (c.uptime_pct ?? 0), 0) / withRuns.length).toFixed(2)
      : null;

  // Sort by uptime ascending — worst first, matching the design. No-run checks
  // (uptime_pct defaults to 0) aren't "worst"; sort them to the bottom.
  const sorted = [...checks].sort((a, b) => {
    const ar = hasRuns(a);
    const br = hasRuns(b);
    if (ar !== br) return ar ? -1 : 1;
    return (a.uptime_pct ?? 0) - (b.uptime_pct ?? 0);
  });

  return (
    <div className="flex flex-col gap-4">
      {/* header / meta row */}
      <div className="flex items-center gap-2">
        <span className="text-[11.5px] text-muted-foreground">
          {checks.length} {checks.length === 1 ? 'check' : 'checks'}, sorted by uptime
        </span>
        <div className="flex-1" />
        {canManage && (
          <Button size="sm" className="h-8 gap-1.5 text-[12px]" onClick={openCreate}>
            <Plus className="h-[13px] w-[13px]" />
            New check
          </Button>
        )}
      </div>

      {error != null && (
        <Notice
          tone="danger"
          role="alert"
          actions={
            <Button variant="outline" size="sm" className="h-7 text-[11.5px]" onClick={() => void load()}>
              Retry
            </Button>
          }
        >
          {error}
        </Notice>
      )}

      {/* summary cards */}
      {checks.length > 0 && (
        <StatStrip>
          <Stat label="Up" value={up} />
          <Stat label="Degraded" value={degraded} valueClassName={degraded > 0 ? 'text-warning' : undefined} />
          <Stat label="Down" value={down} valueClassName={down > 0 ? 'text-destructive' : undefined} />
          <Stat label="Overall uptime" value={overall == null ? '–' : `${overall}%`} />
        </StatStrip>
      )}

      {loading ? (
        <div className="flex items-center justify-center gap-2 py-12 text-[12px] text-muted-foreground">
          <LoadingIcon variant="stripes" className="h-[14px] w-[14px]" />
          Loading checks…
        </div>
      ) : sorted.length === 0 && error == null ? (
        <Empty title={<>No <Term id="synthetic-check">synthetic checks</Term> defined yet.</>}>
          {canManage && (
            <Button size="sm" className="h-8 gap-1.5 text-[12px]" onClick={openCreate}>
              <Plus className="h-[13px] w-[13px]" />
              Create your first check
            </Button>
          )}
        </Empty>
      ) : sorted.length > 0 ? (
        <div className="overflow-x-auto">
        <div className="min-w-[860px]">
          <div className={cn(SYN_COLS, 'h-8 border-b border-border text-[11.5px] font-medium text-muted-foreground')}>
            <span>Check</span>
            <span>Status</span>
            <span>Last 90 runs, newest on the right</span>
            <span className="text-right">Uptime</span>
            <span className="text-right">p50</span>
            <span />
          </div>
          {sorted.map((c) => {
            const status = statusOf(c);
            const st = STATUS_TONE[status];
            return (
              <div key={c.id} className={cn(SYN_COLS, 'border-b border-border/60 py-2 hover:bg-card/50')}>
                {/* name + target */}
                <div className="min-w-0">
                  <div className="text-[12.5px] font-medium text-foreground truncate">{c.name}</div>
                  <div className="mt-0.5 flex gap-3 text-[11px] text-muted-foreground">
                    <span className="truncate font-mono" title={c.target_url}>{c.target_url}</span>
                    <span className="shrink-0">every {c.interval_secs}s</span>
                    <span className="shrink-0">expects {c.expected_status}</span>
                  </div>
                </div>

                {/* A paused check says so; its uptime still shows the recorded runs. */}
                <span title={st.label}>
                  <StatusText tone={c.enabled ? st.tone : 'neutral'} className="text-[12px]">
                    {c.enabled ? st.label : 'Paused'}
                  </StatusText>
                </span>

                {/* uptime history bar */}
                <div className="flex flex-col gap-1">
                  <UptimeBar history={c.history} />
                </div>

                <span
                  className={cn(
                    'text-right text-[12px] tabular-nums',
                    !hasRuns(c)
                      ? 'text-muted-foreground'
                      : (c.uptime_pct ?? 0) >= 99.9
                        ? 'text-foreground'
                        : (c.uptime_pct ?? 0) >= 99
                          ? 'text-warning'
                          : 'text-destructive',
                  )}
                >
                  {hasRuns(c) ? fmtUptime(c.uptime_pct) : '–'}
                </span>
                <span className="text-right text-[12px] tabular-nums text-foreground">{fmtMs(c.p50_latency_ms)}</span>

                {/* actions */}
                <div className="flex items-center justify-end gap-2">
                  {canManage && (
                    <>
                      <Switch
                        className="h-4 w-7"
                        checked={c.enabled}
                        disabled={togglingId === c.id}
                        onCheckedChange={(v) => void handleToggle(c, v)}
                        aria-label={c.enabled ? 'Pause check' : 'Resume check'}
                        title={c.enabled ? 'Pause check' : 'Resume check'}
                      />
                      <div className="flex items-center gap-1">
                        <button
                          onClick={() => openEdit(c)}
                          className="inline-flex items-center rounded p-1 text-muted-foreground hover:bg-foreground/5 hover:text-foreground"
                          title="Edit check"
                          aria-label="Edit check"
                        >
                          <Pencil className="h-[12px] w-[12px]" />
                        </button>
                        <button
                          onClick={() => setDeleting(c)}
                          className="inline-flex items-center rounded p-1 text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
                          title="Delete check"
                          aria-label="Delete check"
                        >
                          <Trash2 className="h-[12px] w-[12px]" />
                        </button>
                      </div>
                    </>
                  )}
                </div>
              </div>
            );
          })}
        </div>
        </div>
      ) : null}

      <SyntheticEditorDialog
        open={editorOpen}
        onOpenChange={setEditorOpen}
        check={editing}
        onSubmit={handleSubmit}
      />

      <ConfirmDialog
        open={deleting != null}
        onOpenChange={(o) => {
          if (!o) setDeleting(null);
        }}
        variant="danger"
        title="Delete check"
        description={
          deleting != null ? (
            <>
              Delete <span className="font-medium text-foreground">{deleting.name}</span>? This
              removes the check definition; recorded run history is retained until it ages out.
            </>
          ) : null
        }
        confirmLabel="Delete"
        loading={deleteBusy}
        loadingLabel="Deleting…"
        confirmIcon={<Trash2 className="h-[11px] w-[11px]" />}
        onConfirm={handleDelete}
      />
    </div>
  );
};

export default SyntheticsTab;
