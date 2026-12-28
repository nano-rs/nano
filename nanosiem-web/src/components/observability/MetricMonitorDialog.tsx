// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * MetricMonitorDialog (NAN-1540, edit NAN-1540c)
 *
 * Create or edit a metric monitor. In create mode the metric / agg / group_by /
 * filters come from the explorer's current query (`seed`); in edit mode they are
 * reconstructed from the existing `monitor` (which carries the same fields). The
 * metric query is shown read-only as a query summary; the analyst supplies the
 * breach test (comparator + threshold) and the evaluation cadence. On submit it
 * POSTs (create) or PUTs (edit) to api.observability.create/updateMetricMonitor.
 *
 * Mirrors SloEditorDialog's dense create/edit form layout + inline error surface.
 */

import { useEffect, useState } from 'react';

import { FormSheet } from '@/components/ui/detail-sheet';
import { Notice } from '@/components/ui/notice';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { api } from '@/lib/api';
import type {
  MetricAgg,
  MetricFilter,
  MetricMonitor,
  MetricMonitorComparator,
  MetricMonitorRequest,
} from '@/lib/api/types';

const FIELD_LABEL = 'text-[11.5px] font-medium text-muted-foreground';

const COMPARATOR_LABEL: Record<MetricMonitorComparator, string> = {
  gt: '>',
  gte: '≥',
  lt: '<',
  lte: '≤',
};

const WINDOW_OPTS: Array<[label: string, secs: number]> = [
  ['5m', 300],
  ['15m', 900],
  ['1h', 3600],
  ['6h', 21600],
  ['24h', 86400],
];

const INTERVAL_OPTS: Array<[label: string, secs: number]> = [
  ['30s', 30],
  ['1m', 60],
  ['5m', 300],
  ['15m', 900],
  ['1h', 3600],
];

/** The metric query the monitor will evaluate (prefilled from the explorer). */
export interface MonitorQuerySeed {
  metric_name: string;
  agg: MetricAgg;
  /**
   * Optional service scope (promoted `service_name` column, NAN-1564). Carried
   * end-to-end so the saved monitor evaluates the same scope the chart showed
   * (O31); undefined/null ⇒ fleet-wide.
   */
  service_name?: string | null;
  group_by?: string;
  filters: MetricFilter[];
}

/** Reconstruct the read-only query seed from an existing monitor (edit mode). */
function seedFromMonitor(m: MetricMonitor): MonitorQuerySeed {
  return {
    metric_name: m.metric_name,
    agg: m.agg,
    service_name: m.service_name,
    group_by: m.group_by,
    filters: m.filters,
  };
}

export interface MetricMonitorDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /**
   * The metric query to monitor (create mode). Required unless `monitor` is set,
   * in which case the query is reconstructed from the monitor.
   */
  seed?: MonitorQuerySeed;
  /** When set, the dialog edits an existing monitor; otherwise it creates one. */
  monitor?: MetricMonitor | null;
  /** Called after a successful create/update so the parent can refresh its list. */
  onCreated?: () => void;
}

export function MetricMonitorDialog({
  open,
  onOpenChange,
  seed,
  monitor,
  onCreated,
}: MetricMonitorDialogProps) {
  const editing = monitor != null;
  // The metric query backing the monitor: from the explorer seed (create) or
  // reconstructed from the monitor (edit). Falls back to an empty seed so the
  // component never reads undefined fields.
  const querySeed: MonitorQuerySeed =
    monitor != null
      ? seedFromMonitor(monitor)
      : seed ?? { metric_name: '', agg: 'count', group_by: undefined, filters: [] };

  const [name, setName] = useState('');
  const [comparator, setComparator] = useState<MetricMonitorComparator>('gt');
  const [threshold, setThreshold] = useState('0');
  const [windowSecs, setWindowSecs] = useState(900);
  const [intervalSecs, setIntervalSecs] = useState(60);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      if (monitor != null) {
        setName(monitor.name);
        setComparator(monitor.comparator);
        setThreshold(String(monitor.threshold));
        setWindowSecs(monitor.window_secs);
        setIntervalSecs(monitor.eval_interval_secs);
      } else {
        setName(`${querySeed.metric_name} ${querySeed.agg} alert`);
        setComparator('gt');
        setThreshold('0');
        setWindowSecs(900);
        setIntervalSecs(60);
      }
      setError(null);
    }
    // querySeed is derived from monitor/seed; depend on the stable identity fields.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, monitor, querySeed.metric_name, querySeed.agg]);

  const thresholdNum = Number(threshold);
  const thresholdValid = threshold.trim() !== '' && Number.isFinite(thresholdNum);
  const windowValid = windowSecs >= intervalSecs;
  const valid = name.trim().length > 0 && thresholdValid && windowValid;

  const fmtCustomDuration = (secs: number): string => {
    if (secs % 86400 === 0) return `${secs / 86400} days (custom)`;
    if (secs % 3600 === 0) return `${secs / 3600} hours (custom)`;
    if (secs % 60 === 0) return `${secs / 60} min (custom)`;
    return `${secs}s (custom)`;
  };
  const windowOptions = WINDOW_OPTS.some(([, s]) => s === windowSecs)
    ? WINDOW_OPTS
    : [...WINDOW_OPTS, [fmtCustomDuration(windowSecs), windowSecs] as [string, number]];
  const intervalOptions = INTERVAL_OPTS.some(([, s]) => s === intervalSecs)
    ? INTERVAL_OPTS
    : [...INTERVAL_OPTS, [fmtCustomDuration(intervalSecs), intervalSecs] as [string, number]];

  const handleSubmit = async () => {
    if (!valid || submitting) return;
    setSubmitting(true);
    setError(null);
    const input: MetricMonitorRequest = {
      name: name.trim(),
      metric_name: querySeed.metric_name,
      agg: querySeed.agg,
      // O31: preserve the service scope (like group_by/filters, part of the
      // read-only query context). '' / null ⇒ undefined = fleet-wide.
      service_name: querySeed.service_name || undefined,
      group_by: querySeed.group_by || undefined,
      filters: querySeed.filters,
      comparator,
      threshold: thresholdNum,
      window_secs: windowSecs,
      eval_interval_secs: intervalSecs,
      // Preserve the existing enabled state on edit; new monitors start enabled.
      enabled: monitor != null ? monitor.enabled : true,
    };
    try {
      if (monitor != null) {
        await api.observability.updateMetricMonitor(monitor.id, input);
      } else {
        await api.observability.createMetricMonitor(input);
      }
      onCreated?.();
      onOpenChange(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSubmitting(false);
    }
  };

  const querySummary = [
    `${querySeed.agg}(${querySeed.metric_name})`,
    // O31: surface the service scope so it's clearly carried, not silently dropped.
    querySeed.service_name ? `service=${querySeed.service_name}` : null,
    querySeed.group_by ? `by ${querySeed.group_by}` : null,
    ...querySeed.filters.map((f) => `${f.key}=${f.value}`),
  ]
    .filter(Boolean)
    .join(', ');

  return (
    <FormSheet
      open={open}
      onOpenChange={onOpenChange}
      size="md"
      title={editing ? 'Edit metric monitor' : 'New metric monitor'}
      description="Alert when a metric aggregate breaches a threshold."
      onSubmit={() => void handleSubmit()}
      submitLabel={editing ? 'Save changes' : 'Create monitor'}
      pending={submitting}
      submitDisabled={!valid}
      submitOnEnter={false}
    >
      <div className="flex flex-col gap-3.5">
          {/* Query summary (prefilled, read-only) */}
          <div>
            <div className={FIELD_LABEL}>Query</div>
            <div className="mt-1 font-mono text-[11.5px] text-foreground break-words">
              {querySummary}
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="mon-name" className={FIELD_LABEL}>
              Name
            </Label>
            <Input
              id="mon-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="p95 checkout latency too high"
              autoFocus
            />
          </div>

          {/* breach test */}
          <div className="flex flex-col gap-1.5">
            <Label className={FIELD_LABEL}>Alert when value is</Label>
            <div className="grid grid-cols-[110px_1fr] gap-2">
              <Select
                value={comparator}
                onValueChange={(v) => setComparator(v as MetricMonitorComparator)}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(Object.keys(COMPARATOR_LABEL) as MetricMonitorComparator[]).map((c) => (
                    <SelectItem key={c} value={c}>
                      <span className="font-mono">{COMPARATOR_LABEL[c]}</span>
                      <span className="text-muted-foreground ml-1.5 text-[11px]">{c}</span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                type="number"
                inputMode="decimal"
                step="any"
                value={threshold}
                onChange={(e) => setThreshold(e.target.value)}
                placeholder="Threshold"
                className="font-mono tabular-nums"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="flex flex-col gap-1.5">
              <Label className={FIELD_LABEL}>Window</Label>
              <Select
                value={String(windowSecs)}
                onValueChange={(v) => setWindowSecs(Number(v))}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {windowOptions.map(([label, secs]) => (
                    <SelectItem key={secs} value={String(secs)}>
                      {label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label className={FIELD_LABEL}>Check every</Label>
              <Select
                value={String(intervalSecs)}
                onValueChange={(v) => setIntervalSecs(Number(v))}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {intervalOptions.map(([label, secs]) => (
                    <SelectItem key={secs} value={String(secs)}>
                      {label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          {!windowValid && (
            <span className="text-[11px] text-destructive">
              Evaluation window must be at least as long as the check interval.
            </span>
          )}

          {error != null && (
            <Notice tone="danger" role="alert">{error}</Notice>
          )}
        </div>
    </FormSheet>
  );
}

export default MetricMonitorDialog;
