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
import { Plus, Pencil, Trash2, AlertTriangle } from 'lucide-react';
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

// O17 (NAN-1721): the backend now returns a distinct "no_data" status when a
// SLO'd service has zero traffic in the window (a hard-down service must NOT
// read as 100% attained). Widen the local status union to cover it until the
// shared `SloStatus` api type carries it (Contract #2).
type SloStatusExt = SloStatus | 'no_data';

// Status → tone classes (mirrors the design's HEALTH map onto nano tokens).
const STATUS_TONE: Record<SloStatusExt, { dot: string; text: string; border: string; bg: string; label: string }> = {
  ok: { dot: 'bg-good', text: 'text-good', border: 'border-border', bg: 'bg-good/10', label: 'Healthy' },
  at_risk: { dot: 'bg-warn', text: 'text-warn', border: 'border-warn/30', bg: 'bg-warn/10', label: 'Burning' },
  breaching: { dot: 'bg-danger', text: 'text-danger', border: 'border-danger/30', bg: 'bg-danger/10', label: 'Breaching' },
  partial: { dot: 'bg-border-2', text: 'text-fg-4', border: 'border-border', bg: 'bg-foreground/5', label: 'Partial' },
  no_data: { dot: 'bg-border-2', text: 'text-fg-4', border: 'border-border', bg: 'bg-foreground/5', label: 'No data' },
};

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
    <div className="flex flex-col gap-3.5">
      {slos.some((s) => s.status === 'no_data' || s.status === 'partial') && (
        <div className="border border-border px-3 py-2 text-[11px] text-fg-3">
          No data means no matching spans arrived yet. Partial means the SLO window is not full yet.
          <TelemetrySetupHint />
        </div>
      )}
      {/* header / meta row */}
      <div className="flex items-center gap-2">
        <span className="font-mono text-[10px] uppercase tracking-[0.12em] text-fg-3">
          {slos.length} <Term id="slo">{slos.length === 1 ? 'SLO' : 'SLOs'}</Term>
        </span>
        {burning > 0 && (
          <span className="font-mono text-[11px] text-warn">
            {burning} <Term id="burn-rate">burning budget</Term>
          </span>
        )}
        <span className="text-[11px] text-fg-4">· sorted by budget consumed</span>
        <div className="flex-1" />
        {canManage && (
          <Button size="sm" className="h-7 gap-1.5 text-[11.5px]" onClick={openCreate}>
            <Plus className="h-[13px] w-[13px]" />
            New SLO
          </Button>
        )}
      </div>

      {error != null && (
        <div className="flex items-center gap-2 rounded-lg border border-danger/30 bg-danger/[0.06] px-3.5 py-2.5 text-[12px] text-danger">
          <AlertTriangle className="h-[14px] w-[14px] shrink-0" />
          <span className="flex-1">{error}</span>
          <button onClick={() => void load()} className="text-[11px] underline hover:no-underline">
            retry
          </button>
        </div>
      )}

      {loading ? (
        <div className="flex items-center justify-center gap-2 py-12 text-[12px] text-fg-3">
          <LoadingIcon className="h-[14px] w-[14px]" />
          Loading SLOs…
        </div>
      ) : sorted.length === 0 && error == null ? (
        <div className="flex flex-col items-center gap-3 py-12 text-center">
          <span className="text-[12.5px] text-fg-3">No SLOs defined yet.</span>
          {canManage && (
            <Button size="sm" className="h-7 gap-1.5 text-[11.5px]" onClick={openCreate}>
              <Plus className="h-[13px] w-[13px] " />
              Define your first SLO
            </Button>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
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
              <div
                key={s.id}
                className={cn(
                  'flex flex-col gap-3 rounded-lg border bg-card p-3.5',
                  tone.border,
                )}
              >
                {/* title row */}
                <div className="flex items-start gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13px] font-medium leading-tight text-fg">
                      {s.name}
                    </div>
                    <div className="mt-0.5 flex items-center gap-1.5 font-mono text-[10.5px] text-fg-4">
                      <button
                        onClick={() => onOpenService(s.service)}
                        className="truncate text-fg-3 hover:text-brand"
                        title={`View ${s.service} detail`}
                      >
                        {s.service}
                      </button>
                      <span>·</span>
                      <span>target {fmtPct(targetPct, 2)}</span>
                      <span>·</span>
                      <span>{s.window_days}d</span>
                      {s.sli_kind === 'latency' && s.latency_threshold_ms != null && (
                        <>
                          <span>·</span>
                          <span>&lt;{s.latency_threshold_ms}ms</span>
                        </>
                      )}
                      {s.evaluated_at && (
                        <>
                          <span>·</span>
                          <span title={`Last scheduled evaluation ${s.evaluated_at}`}>eval {fmtAgo(s.evaluated_at)}</span>
                        </>
                      )}
                    </div>
                  </div>
                  <span
                    className={cn(
                      'inline-flex shrink-0 items-center gap-1 rounded border px-1.5 py-0.5 text-[9.5px] font-medium',
                      tone.border,
                      tone.bg,
                      tone.text,
                    )}
                  >
                    <span className={cn('h-1.5 w-1.5 rounded-full', tone.dot)} />
                    {tone.label}
                  </span>
                </div>

                {/* metrics */}
                <div className="grid grid-cols-3 gap-2">
                  <Metric
                    label="current"
                    value={noData ? '–' : fmtPct(currentPct, 2)}
                    cls={noData ? 'text-fg-4' : metPlan ? 'text-good' : 'text-danger'}
                  />
                  <Metric
                    label="budget left"
                    value={noData ? '–' : fmtPct(remaining, 0)}
                    cls={
                      noData
                        ? 'text-fg-4'
                        : budget <= 0
                          ? 'text-danger'
                          : budget < 25
                            ? 'text-warn'
                            : 'text-fg'
                    }
                  />
                  <Metric
                    label="burn rate"
                    value={noData ? '–' : `${burn.toFixed(1)}×`}
                    cls={
                      noData
                        ? 'text-fg-4'
                        : burn >= 5
                          ? 'text-danger'
                          : burn >= 2
                            ? 'text-warn'
                            : 'text-fg-2'
                    }
                  />
                </div>

                {/* error budget bar */}
                <div>
                  <div className="mb-1 flex items-center justify-between font-mono text-[9.5px] text-fg-4">
                    <span>
                      <Term id="error-budget">error budget</Term> consumed
                    </span>
                    <span
                      className={cn(
                        noData
                          ? 'text-fg-4'
                          : consumedPct >= 100
                            ? 'text-danger'
                            : consumedPct >= 75
                              ? 'text-warn'
                              : 'text-fg-3',
                      )}
                    >
                      {noData ? '–' : fmtPct(Math.max(0, consumedPct), 0)}
                    </span>
                  </div>
                  <BudgetBar consumedPct={noData ? 0 : consumedPct} />
                </div>

                {/* actions */}
                {canManage && (
                  <div className="flex items-center justify-end gap-1 border-t border-border/50 pt-2">
                    <button
                      onClick={() => openEdit(s)}
                      className="inline-flex items-center gap-1 rounded px-1.5 py-1 text-[10.5px] text-fg-3 hover:bg-fg/5 hover:text-fg"
                    >
                      <Pencil className="h-[11px] w-[11px]" />
                      Edit
                    </button>
                    <button
                      onClick={() => setDeleting(s)}
                      className="inline-flex items-center gap-1 rounded px-1.5 py-1 text-[10.5px] text-fg-3 hover:bg-danger/10 hover:text-danger"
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

function Metric({ label, value, cls }: { label: string; value: string; cls: string }) {
  return (
    <div className="flex flex-col">
      <span className="text-[9px] uppercase tracking-wider text-fg-4">{label}</span>
      <span className={cn('mt-0.5 font-mono text-[15px] leading-none tabular-nums', cls)}>
        {value}
      </span>
    </div>
  );
}

export default SlosTab;
