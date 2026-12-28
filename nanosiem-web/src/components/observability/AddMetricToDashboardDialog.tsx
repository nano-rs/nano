// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * AddMetricToDashboardDialog (NAN-1540)
 *
 * Persists the explorer's current metric query as an `obs_metric` dashboard
 * widget — either appended to an existing dashboard or in a new one. Delegates
 * the panel/layout mechanics to the dashboard `addMetricToDashboard` helper
 * (components/dashboard/metric-widget.ts) so the explorer never reaches into
 * dashboard internals.
 */

import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';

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
import { useDashboards } from '@/hooks/use-api';
import { addMetricToDashboard } from '@/components/dashboard';
import { isDashboardConflictError } from '@/lib/api/dashboards';
import type { MetricWidgetConfig } from '@/lib/api/types';
import { FilterTabs } from '@/components/ui/filter-tabs';

const FIELD_LABEL = 'text-[11.5px] font-medium text-muted-foreground';

export interface AddMetricToDashboardDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The metric query to save (already in the dashboard widget shape). */
  metricConfig: MetricWidgetConfig;
  /** Default panel title (e.g. the metric name). */
  defaultTitle: string;
}

export function AddMetricToDashboardDialog({
  open,
  onOpenChange,
  metricConfig,
  defaultTitle,
}: AddMetricToDashboardDialogProps) {
  const navigate = useNavigate();
  const { data: dashboards } = useDashboards('my');

  const [mode, setMode] = useState<'existing' | 'new'>('new');
  const [dashboardId, setDashboardId] = useState('');
  const [newName, setNewName] = useState('Metrics');
  const [title, setTitle] = useState(defaultTitle);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      const has = (dashboards?.length ?? 0) > 0;
      setMode(has ? 'existing' : 'new');
      setDashboardId(dashboards?.[0]?.id ?? '');
      setNewName('Metrics');
      setTitle(defaultTitle);
      setError(null);
    }
  }, [open, dashboards, defaultTitle]);

  const valid = mode === 'existing' ? dashboardId !== '' : newName.trim().length > 0;

  const handleSave = async () => {
    if (!valid || saving) return;
    setSaving(true);
    setError(null);
    try {
      const id = await addMetricToDashboard({
        dashboardId: mode === 'existing' ? dashboardId : undefined,
        newDashboardName: mode === 'new' ? newName : undefined,
        title,
        metricConfig,
      });
      onOpenChange(false);
      navigate(`/dashboards/${id}`);
    } catch (e) {
      setError(
        isDashboardConflictError(e)
          ? 'This dashboard changed while you had it open. Try adding again.'
          : e instanceof Error
            ? e.message
            : String(e),
      );
    } finally {
      setSaving(false);
    }
  };

  return (
    <FormSheet
      open={open}
      onOpenChange={onOpenChange}
      size="md"
      title="Add to dashboard"
      description="Save this metric query as a panel on a dashboard."
      onSubmit={() => void handleSave()}
      submitLabel="Add panel"
      pending={saving}
      submitDisabled={!valid}
      submitOnEnter={false}
    >
      <div className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="metric-panel-title" className={FIELD_LABEL}>
              Panel title
            </Label>
            <Input
              id="metric-panel-title"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder={defaultTitle}
              autoFocus
            />
          </div>

          {/* destination toggle */}
          <FilterTabs
            aria-label="Save to"
            value={mode}
            onValueChange={setMode}
            options={[
              { value: 'existing', label: 'Existing', disabled: (dashboards?.length ?? 0) === 0 },
              { value: 'new', label: 'New' },
            ]}
          />

          {mode === 'existing' ? (
            <div className="flex flex-col gap-1.5">
              <Label className={FIELD_LABEL}>Dashboard</Label>
              <Select value={dashboardId} onValueChange={setDashboardId}>
                <SelectTrigger>
                  <SelectValue placeholder="Select dashboard" />
                </SelectTrigger>
                <SelectContent>
                  {(dashboards ?? []).map((d) => (
                    <SelectItem key={d.id} value={d.id}>
                      {d.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          ) : (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="metric-new-dash" className={FIELD_LABEL}>
                New dashboard name
              </Label>
              <Input
                id="metric-new-dash"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="Metrics"
              />
            </div>
          )}

          {error != null && (
            <Notice tone="danger" role="alert">{error}</Notice>
          )}
        </div>
    </FormSheet>
  );
}

export default AddMetricToDashboardDialog;
