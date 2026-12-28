// SPDX-License-Identifier: AGPL-3.0-or-later

import { TelemetrySetupHint } from '@/components/observability/TelemetrySetupHint';

// SlosTab (NAN-1536) — service-level objectives with error-budget cards.
//
// Ported from the design handoff (obs-alerts.jsx · SLOView + obs-charts2.jsx ·
// BudgetBar) into nano's real app, wired to the live SLO backend:
//   - api.observability.listSlos()  — cards + computed budget/burn/status
//   - api.observability.createSlo() / updateSlo() / deleteSlo() — CRUD editor
//
// The backend returns `current`/`budget_remaining_pct`/`burn_rate`/`status`
// already computed from otel_spans over the rolling window; this surface only
// presents them. Each SLO's service links into the Service detail drill-in.

import { useCallback, useEffect, useState } from 'react';
import { Plus, Pencil, Trash2 } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { api } from '@/lib/api';
import type { Slo, SloInput, SloStatus } from '@/lib/api/observability';
import { ApiClientError } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { BudgetBar } from '@/components/observability/charts';
import { SloEditorDialog } from '@/components/observability/SloEditorDialog';
import { cn } from '@/lib/utils';
import { fmtAgo } from '@/components/observability/format';
import { useAuth } from '@/contexts/AuthContext';
import type { ObservabilityTabProps } from '../types';
import { Term } from '@/components/ui/term';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { Notice } from '@/components/ui/notice';
import { Empty } from '@/components/ui/empty';

// O17 (NAN-1721): the backend now returns a distinct "no_data" status when a
// SLO'd service has zero traffic in the window (a hard-down service must NOT
// read as 100% attained). Widen the local status union to cover it until the
// shared `SloStatus` api type carries it (Contract #2).
type SloStatusExt = SloStatus | 'no_data';

// Status → tone and label.
const STATUS_TONE: Record<SloStatusExt, { tone: StatusTone; label: string }> = {
  ok: { tone: 'success', label: 'Healthy' },
  at_risk: { tone: 'warning', label: 'Burning' },
  breaching: { tone: 'danger', label: 'Breaching' },
  partial: { tone: 'neutral', label: 'Partial' },
  no_data: { tone: 'neutral', label: 'No data' },
};

const SLO_COLS =
  'grid grid-cols-[minmax(260px,1.6fr)_90px_80px_90px_80px_minmax(150px,1fr)_130px] gap-4 items-center';

const fmtPct = (v: number, digits = 2): string => `${v.toFixed(digits)}%`;

export function SlosTab({ onOpenService }: ObservabilityTabProps) {
  const { hasPermission } = useAuth();
  const canManage = hasPermission('settings:system');
  const [slos, setSlos] = useState<Slo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [editorOpen, setEditorOpen] = useState(false);
  const [editing, setEditing] = useState<Slo | null>(null);
  const [deleting, setDeleting] = useState<Slo | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.observability.listSlos();
      setSlos(res.slos);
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
    async (input: SloInput) => {
      if (editing != null) {
        await api.observability.updateSlo(editing.id, input);
      } else {
        await api.observability.createSlo(input);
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
      await api.observability.deleteSlo(deleting.id);
      setDeleting(null);
      await load();
    } catch (e) {
      setError(e instanceof ApiClientError ? e.message : e instanceof Error ? e.message : String(e));
    } finally {
      setDeleteBusy(false);
    }
  }, [deleting, load]);

  const openCreate = () => {
    setEditing(null);
    setEditorOpen(true);
  };
  const openEdit = (slo: Slo) => {
    setEditing(slo);
    setEditorOpen(true);
  };

  // Sort by budget consumed (most consumed first), matching the design.
  const sorted = [...slos].sort(
    (a, b) => (a.budget_remaining_pct ?? Infinity) - (b.budget_remaining_pct ?? Infinity),
  );
  // A no-data SLO is neither healthy nor "burning" — exclude it from the count.
  const burning = slos.filter((s) => {
    const st = s.status as SloStatusExt;
    return st === 'at_risk' || st === 'breaching';
  }).length;

  return (
    <div className="flex flex-col gap-4">
      {slos.some((s) => s.status === 'no_data' || s.status === 'partial') && (
        <div className="text-[11.5px] text-muted-foreground">
          No data means no matching spans arrived yet. Partial means the SLO window is not full yet.
          <TelemetrySetupHint />
        </div>
      )}
      {/* header / meta row */}
      <div className="flex items-center gap-2">
        <span className="text-[11.5px] text-muted-foreground">
          {slos.length} <Term id="slo">{slos.length === 1 ? 'SLO' : 'SLOs'}</Term>, sorted by budget consumed
        </span>
        {burning > 0 && (
          <span className="text-[11.5px] text-warning">
            {burning} <Term id="burn-rate">burning budget</Term>
          </span>
        )}
        <div className="flex-1" />
        {canManage && (
          <Button size="sm" className="h-8 gap-1.5 text-[12px]" onClick={openCreate}>
            <Plus className="h-[13px] w-[13px]" />
            New SLO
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

      {loading ? (
        <div className="flex items-center justify-center gap-2 py-12 text-[12px] text-muted-foreground">
          <LoadingIcon variant="stripes" className="h-[14px] w-[14px]" />
          Loading SLOs…
        </div>
      ) : sorted.length === 0 && error == null ? (
        <Empty title="No SLOs defined yet.">
          {canManage && (
            <Button size="sm" className="h-8 gap-1.5 text-[12px]" onClick={openCreate}>
              <Plus className="h-[13px] w-[13px] " />
              Define your first SLO
            </Button>
          )}
        </Empty>
      ) : (
        <div className="overflow-x-auto">
        <div className="min-w-[980px]">
          <div className={cn(SLO_COLS, 'h-8 border-b border-border text-[11.5px] font-medium text-muted-foreground')}>
            <span>Name</span>
            <span>Status</span>
            <span className="text-right">Current</span>
            <span className="text-right">Budget left</span>
            <span className="text-right">Burn rate</span>
            <span>
              <Term id="error-budget">Error budget</Term> consumed
            </span>
            <span />
          </div>
          {sorted.map((s) => {
            const tone = STATUS_TONE[s.status];
            // O17: a no-data SLO has no meaningful budget/burn — render the
            // figures neutral ("–") instead of a fabricated 100% / 0% consumed.
            const noData = s.status === 'no_data' || s.status === 'partial' || s.current == null || s.budget_remaining_pct == null || s.burn_rate == null;
            const budget = s.budget_remaining_pct ?? 0;
            const burn = s.burn_rate ?? 0;
            // budget_remaining_pct: 100 = full budget, can go negative.
            const consumedPct = 100 - budget;
            const remaining = Math.max(0, budget);
            const targetPct = s.target * 100;
            const currentPct = (s.current ?? 0) * 100;
            const metPlan = s.current != null && s.current >= s.target;
            return (
              <div key={s.id} className={cn(SLO_COLS, 'border-b border-border/60 py-2 hover:bg-card/50')}>
                <div className="min-w-0">
                  <div className="truncate text-[12.5px] font-medium text-foreground">{s.name}</div>
                  <div className="mt-0.5 flex items-center gap-3 whitespace-nowrap text-[11px] text-muted-foreground">
                    <button
                      onClick={() => onOpenService(s.service)}
                      className="truncate font-mono hover:text-primary"
                      title={`View ${s.service} detail`}
                    >
                      {s.service}
                    </button>
                    <span>target {fmtPct(targetPct, 2)}</span>
                    <span>{s.window_days}d</span>
                    {s.sli_kind === 'latency' && s.latency_threshold_ms != null && (
                      <span>&lt;{s.latency_threshold_ms}ms</span>
                    )}
                    {s.evaluated_at && (
                      <span title={`Last scheduled evaluation ${s.evaluated_at}`}>checked {fmtAgo(s.evaluated_at)}</span>
                    )}
                  </div>
                </div>
                <StatusText tone={tone.tone} className="text-[12px]">{tone.label}</StatusText>
                <Metric
                  value={noData ? '–' : fmtPct(currentPct, 2)}
                  cls={noData ? 'text-muted-foreground' : metPlan ? 'text-foreground' : 'text-destructive'}
                />
                <Metric
                  value={noData ? '–' : fmtPct(remaining, 0)}
                  cls={
                    noData
                      ? 'text-muted-foreground'
                      : budget <= 0
                        ? 'text-destructive'
                        : budget < 25
                          ? 'text-warning'
                          : 'text-foreground'
                  }
                />
                <Metric
                  value={noData ? '–' : `${burn.toFixed(1)}×`}
                  cls={
                    noData
                      ? 'text-muted-foreground'
                      : burn >= 5
                        ? 'text-destructive'
                        : burn >= 2
                          ? 'text-warning'
                          : 'text-foreground'
                  }
                />

                {/* error budget bar */}
                <div className="flex items-center gap-2">
                  <div className="min-w-0 flex-1">
                    <BudgetBar consumedPct={noData ? 0 : consumedPct} />
                  </div>
                    <span
                      className={cn(
                        'w-10 text-right text-[11px] tabular-nums',
                        noData
                          ? 'text-muted-foreground'
                          : consumedPct >= 100
                            ? 'text-destructive'
                            : consumedPct >= 75
                              ? 'text-warning'
                              : 'text-muted-foreground',
                      )}
                    >
                      {noData ? '–' : fmtPct(Math.max(0, consumedPct), 0)}
                    </span>
                </div>

                {/* actions */}
                {canManage && (
                  <div className="flex items-center justify-end gap-1">
                    <button
                      onClick={() => openEdit(s)}
                      className="inline-flex items-center gap-1 rounded px-1.5 py-1 text-[11px] text-muted-foreground hover:bg-foreground/5 hover:text-foreground"
                    >
                      <Pencil className="h-[11px] w-[11px]" />
                      Edit
                    </button>
                    <button
                      onClick={() => setDeleting(s)}
                      className="inline-flex items-center gap-1 rounded px-1.5 py-1 text-[11px] text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
                    >
                      <Trash2 className="h-[11px] w-[11px]" />
                      Delete
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
        </div>
      )}

      <SloEditorDialog
        open={editorOpen}
        onOpenChange={setEditorOpen}
        slo={editing}
        onSubmit={handleSubmit}
      />

      <ConfirmDialog
        open={deleting != null}
        onOpenChange={(o) => {
          if (!o) setDeleting(null);
        }}
        variant="danger"
        title="Delete SLO"
        description={
          deleting != null ? (
            <>
              Delete{' '}
              <span className="font-medium text-foreground">{deleting.name}</span> for{' '}
              <span className="font-mono text-foreground">{deleting.service}</span>? This removes
              the objective definition; span data is unaffected.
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
}

function Metric({ value, cls }: { value: string; cls: string }) {
  return <span className={cn('text-right text-[12px] tabular-nums', cls)}>{value}</span>;
}

export default SlosTab;
