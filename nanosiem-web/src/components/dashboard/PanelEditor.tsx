// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * PanelEditor Component
 * 
 * Dialog for configuring individual panel settings including:
 * - Query input with mode toggle (piped/SQL)
 * - Visualization type selector
 * - Type-specific configuration options
 * - Time range mode selector (dashboard/custom)
 * - Drilldown configuration
 * 
 * Requirements: 3.2, 3.3, 4.1, 4.4, 6.6
 */

import { useState, useCallback, useMemo } from 'react';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { FilterTabs } from '@/components/ui/filter-tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { NumberInput } from '@/components/ui/number-input';
import { Label } from '@/components/ui/label';
import { QueryEditor } from '@/components/editor';
import { DatasetSelector } from '@/components/search/DatasetSelector';
import { datasetOfQuery, withDatasetPrefix } from '@/lib/dataset-prefix';
import { Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  ChartColumn,
  LineChart,
  PieChart,
  Table,
  Activity,
  Hash,
  Clock,
  CircleAlert,
  CircleCheck,
  FlaskConical,
  Layers,
  } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { Textarea } from '@/components/ui/textarea';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { api } from '@/lib/api';
import type { MelodApiResponse } from '@/lib/api';
import { useMelodJob } from '@/enterprise/hooks/use-melod-job';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useAuth } from '@/contexts/AuthContext';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { DateTimeRangePicker } from '@/components/ui/date-time-range-picker';
import { QueryTestModal } from './QueryTestModal';
import { type TimeRangeValue } from '@/hooks/use-api';
import {
  hydrateDashboardTimeRange,
  serializeDashboardTimeRange,
} from '@/lib/dashboard-time-range';
import type {
  PanelConfig,
  VisualizationType,
  VisualizationConfig,
  TimeRange,
  SerializedTimeRange,
} from '@/lib/api';
import { Term } from '@/components/ui/term';

export interface PanelEditorProps {
  panel?: PanelConfig;
  onSave: (panel: PanelConfig) => void;
  onCancel: () => void;
  /** Variable values to use for query testing */
  variables?: Record<string, string>;
}

const VISUALIZATION_TYPES: { value: VisualizationType; label: string; icon: React.ReactNode; description: string }[] = [
  { value: 'bar', label: 'Bar Chart', icon: <ChartColumn className="w-4 h-4" />, description: 'Compare values' },
  { value: 'line', label: 'Line Chart', icon: <LineChart className="w-4 h-4" />, description: 'Show trends' },
  { value: 'area', label: 'Area Chart', icon: <Activity className="w-4 h-4" />, description: 'Show volume' },
  { value: 'pie', label: 'Pie Chart', icon: <PieChart className="w-4 h-4" />, description: 'Show proportions' },
  { value: 'table', label: 'Table', icon: <Table className="w-4 h-4" />, description: 'Display rows' },
  { value: 'single_value', label: 'Single Value', icon: <Hash className="w-4 h-4" />, description: 'Single metric' },
  { value: 'timeline', label: 'Timeline', icon: <Activity className="w-4 h-4" />, description: 'Events over time' },
  // NAN-708: 'tree' (uses `| tree`) and 'flow' (uses `| funnel`) removed from
  // the picker — those commands have dedicated nanosiem pages and are
  // rejected by the panel_query handler at runtime (see
  // `validate_panel_query_commands` in nanosiem-core). Keeping them in the
  // picker would let users author panels that fail at refresh time.
  { value: 'ranked_bar', label: 'Ranked Bar', icon: <ChartColumn className="w-4 h-4" />, description: 'Top/rare value analysis' },
  { value: 'transaction', label: 'Transaction', icon: <Layers className="w-4 h-4" />, description: 'Grouped event sequences' },
];

const VIZ_CONFIG_KEYS: Record<VisualizationType, ReadonlyArray<keyof VisualizationConfig>> = {
  bar: ['orientation', 'stacked'],
  line: ['showPoints', 'smooth'],
  area: ['smooth', 'fillOpacity', 'stacked'],
  pie: ['showLabels', 'donut'],
  table: ['columns', 'pageSize'],
  single_value: ['unit', 'thresholds', 'showTrend', 'trendColorMode'],
  timeline: ['bucketSize', 'smooth', 'fillOpacity', 'stacked'],
  tree: ['parentField', 'childField', 'labelField'],
  ranked_bar: ['orientation', 'showPercent'],
  transaction: ['maxEventsShown'],
  flow: ['flowType'],
  obs_metric: [],
};

function pruneConfigForVizType(
  config: VisualizationConfig,
  nextType: VisualizationType,
): VisualizationConfig {
  const allowed = new Set<keyof VisualizationConfig>(VIZ_CONFIG_KEYS[nextType] ?? []);
  const next: VisualizationConfig = {};
  for (const key of Object.keys(config) as Array<keyof VisualizationConfig>) {
    if (allowed.has(key) && config[key] !== undefined) {
      (next as Record<string, unknown>)[key] = config[key];
    }
  }
  return next;
}

function generateTempId(): string {
  return `temp-${Date.now()}-${Math.random().toString(36).substring(2, 11)}`;
}

// DSH25: a panel's custom range is now persisted as a RELATIVE SerializedTimeRange
// (e.g. { type: 'preset', preset: 'Last 7 days' }) so "Last 7 days" stays a
// rolling window instead of being frozen to absolute save-time timestamps.
// Older panels persisted an absolute { start, end } — hydrate both shapes.
function hydratePanelCustomRange(cr: TimeRange | undefined): TimeRangeValue {
  if (!cr) return { type: 'preset', preset: 'Last 24 hours' };
  if ('type' in cr) {
    return hydrateDashboardTimeRange(cr as unknown as SerializedTimeRange);
  }
  return { type: 'custom', start: new Date(cr.start), end: new Date(cr.end) };
}

/** Example queries / tree fields in the active schema profile's names. */
function panelEditorPlaceholders(isOcsf: boolean) {
  return isOcsf
    ? {
        sql: 'SELECT "http_response.code" AS code, COUNT(*) AS count FROM ocsf_logs WHERE $__timeFilter(timestamp) GROUP BY code',
        treeParent: 'process.parent_process.pid',
        treeChild: 'process.pid',
      }
    : {
        sql: 'SELECT "http_response.code" AS code, COUNT(*) AS count FROM ocsf_logs WHERE $__timeFilter(timestamp) GROUP BY code',
        treeParent: 'parent_process_id',
        treeChild: 'process_id',
      };
}

export function PanelEditor({ panel, onSave, onCancel, variables }: PanelEditorProps) {
  const { isOcsf } = useSchemaFieldMap();
  const placeholders = panelEditorPlaceholders(isOcsf);
  const [title, setTitle] = useState(panel?.title || '');
  const [query, setQuery] = useState(panel?.query || '');
  const [queryMode, setQueryMode] = useState<'piped' | 'sql'>(panel?.queryMode || 'piped');
  const [visualizationType, setVisualizationType] = useState<VisualizationType>(
    panel?.visualizationType || 'bar'
  );
  const [visualizationConfig, setVisualizationConfig] = useState<VisualizationConfig>(
    panel?.visualizationConfig || {}
  );
  const [timeRangeMode, setTimeRangeMode] = useState<'dashboard' | 'custom'>(
    panel?.timeRangeMode || 'dashboard'
  );
  const [customTimeRange, setCustomTimeRange] = useState<TimeRangeValue>(() =>
    hydratePanelCustomRange(panel?.customTimeRange),
  );
  const [drilldownEnabled, setDrilldownEnabled] = useState(panel?.drilldownEnabled ?? true);
  const [drilldownTemplate, setDrilldownTemplate] = useState(panel?.drilldownTemplate || '');
  const [showDiscardConfirm, setShowDiscardConfirm] = useState(false);
  const [queryTestResult, setQueryTestResult] = useState<{
    status: 'idle' | 'success' | 'error';
    message?: string;
    rowCount?: number;
    executionTime?: number;
  }>({ status: 'idle' });
  const [showTestModal, setShowTestModal] = useState(false);
  const [activeTab, setActiveTab] = useState('query');

  // AI assistance state
  const [showAiInput, setShowAiInput] = useState(false);
  const [aiPrompt, setAiPrompt] = useState('');
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const queryJob = useMelodJob<MelodApiResponse>();

  // NAN-2356: `useMelodJob` resolves to a no-op stub in open builds — its
  // `start()` returns a rejected promise. Gate the affordance on both the
  // enterprise capability and the `melod:query` permission so unprivileged
  // roles don't hit 403s.
  const { capabilities } = useCapabilities();
  const { hasPermission } = useAuth();
  const canAskAi = capabilities.melod && hasPermission('melod:query');

  const isObsMetric = visualizationType === 'obs_metric';
  const isValid = useMemo(
    () =>
      title.trim().length > 0 &&
      (isObsMetric ? Boolean(panel?.metricConfig) : query.trim().length > 0),
    [title, query, isObsMetric, panel?.metricConfig],
  );

  // Keep full `visualizationConfig` in local state while the user compares viz
  // types so switching `single_value -> table -> single_value` never wipes
  // `thresholds` or `table.columns`; prune only at save / preview / dirty boundaries.
  const effectiveVisualizationConfig = useMemo(
    () => pruneConfigForVizType(visualizationConfig, visualizationType),
    [visualizationConfig, visualizationType],
  );

  // DSH47: track whether the form differs from what it opened with, so an
  // Escape / overlay-click / Cancel doesn't silently discard a whole panel of
  // edits. (customTimeRange is intentionally excluded — comparing hydrated Date
  // objects is noisy; the fields below cover the discard-worthy signals.)
  const initialSnapshot = useMemo(
    () =>
      JSON.stringify({
        title: (panel?.title || '').trim(),
        query: (panel?.query || '').trim(),
        queryMode: panel?.queryMode || 'piped',
        visualizationType: panel?.visualizationType || 'bar',
        visualizationConfig: pruneConfigForVizType(
          panel?.visualizationConfig || {},
          panel?.visualizationType || 'bar',
        ),
        timeRangeMode: panel?.timeRangeMode || 'dashboard',
        drilldownEnabled: panel?.drilldownEnabled ?? true,
        drilldownTemplate: (panel?.drilldownTemplate || '').trim(),
      }),
    [panel],
  );
  const isDirty = useMemo(
    () =>
      JSON.stringify({
        title: title.trim(),
        query: query.trim(),
        queryMode,
        visualizationType,
        visualizationConfig: effectiveVisualizationConfig,
        timeRangeMode,
        drilldownEnabled,
        drilldownTemplate: drilldownTemplate.trim(),
      }) !== initialSnapshot,
    [title, query, queryMode, visualizationType, effectiveVisualizationConfig, timeRangeMode, drilldownEnabled, drilldownTemplate, initialSnapshot],
  );

  // DSH47: close the sheet only after a dirty-confirm.
  const handleRequestClose = useCallback(() => {
    if (isDirty) {
      setShowDiscardConfirm(true);
    } else {
      onCancel();
    }
  }, [isDirty, onCancel]);

  const handleTestResult = useCallback((result: { 
    valid: boolean; 
    rowCount?: number; 
    executionTime?: number;
    error?: string;
  }) => {
    if (result.valid) {
      setQueryTestResult({
        status: 'success',
        message: 'Query executed successfully',
        rowCount: result.rowCount,
        executionTime: result.executionTime,
      });
    } else {
      setQueryTestResult({
        status: 'error',
        message: result.error || 'Query execution failed',
      });
    }
  }, []);

  const handleSave = useCallback(() => {
    if (!isValid) return;
    const panelConfig: PanelConfig = {
      id: panel?.id || generateTempId(),
      title: title.trim(),
      query: query.trim(),
      queryMode,
      visualizationType,
      visualizationConfig: effectiveVisualizationConfig,
      timeRangeMode,
      // DSH25: persist the RELATIVE range (preset stays rolling); resolved to
      // absolute at query time in the view/editor. Runtime shape is a
      // SerializedTimeRange; PanelConfig types it as TimeRange for back-compat.
      customTimeRange:
        timeRangeMode === 'custom'
          ? (serializeDashboardTimeRange(customTimeRange) as unknown as TimeRange)
          : undefined,
      drilldownEnabled: queryMode === 'sql' || isObsMetric ? false : drilldownEnabled,
      drilldownTemplate:
        queryMode === 'sql' || isObsMetric ? undefined : (drilldownTemplate.trim() || undefined),
      ...(isObsMetric && panel?.metricConfig ? { metricConfig: panel.metricConfig } : {}),
    };
    onSave(panelConfig);
  }, [panel?.id, panel?.metricConfig, title, query, queryMode, visualizationType, effectiveVisualizationConfig,
      timeRangeMode, customTimeRange, drilldownEnabled, drilldownTemplate, isObsMetric, isValid, onSave]);

  const handleVisualizationTypeChange = useCallback((nextType: VisualizationType) => {
    setVisualizationType(nextType);
  }, []);

  const updateVisualizationConfig = useCallback((key: string, value: unknown) => {
    setVisualizationConfig(prev => {
      if (value === undefined) {
        const next = { ...prev };
        delete (next as Record<string, unknown>)[key];
        return next;
      }
      return { ...prev, [key]: value };
    });
  }, []);

  // Handle AI query generation
  const handleAskAi = useCallback(async () => {
    if (!aiPrompt.trim()) return;

    setAiLoading(true);
    setAiError(null);

    try {
      const response = await queryJob.start(() => api.melodBuildQuery({
        message: aiPrompt,
        query_mode: queryMode === 'sql' ? 'advanced' : 'standard',
        time_range: {
          start: new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString(),
          end: new Date().toISOString(),
        },
      }));

      if (response.query) {
        // Use nPL query for standard mode, SQL for advanced mode
        const generatedQuery = queryMode === 'sql' ? response.query.sql_query : response.query.npl_query;
        setQuery(generatedQuery);
        setShowAiInput(false);
        setAiPrompt('');
      } else {
        setAiError('Failed to generate query');
      }
    } catch (err) {
      setAiError((err as Error).message || 'Failed to generate query');
    } finally {
      setAiLoading(false);
    }
  }, [aiPrompt, queryMode, queryJob]);

  return (
    <>
    <DetailSheet
      open
      onOpenChange={open => { if (!open) handleRequestClose(); }}
      size="lg"
      title={panel ? 'Edit Panel' : 'Add Panel'}
      description="Configure the query, visualization, and settings."
      footer={
        <>
          <Button variant="outline" size="sm" className="h-8" onClick={handleRequestClose}>
            Cancel
          </Button>
          <Button size="sm" className="h-8" onClick={handleSave} disabled={!isValid}>
            {panel ? 'Update panel' : 'Add panel'}
          </Button>
        </>
      }
    >
        <div className="flex flex-col gap-4">
          <div className="flex flex-col gap-1.5">
            <Label className="text-[11px] text-muted-foreground font-medium">
              Panel title
            </Label>
            <Input
              value={title}
              onChange={e => setTitle(e.target.value)}
              placeholder="Enter panel title"
              className="h-8 text-[12.5px]"
            />
          </div>

          <Tabs value={activeTab} onValueChange={setActiveTab}>
            <TabsList className="h-8 p-0.5">
              <TabsTrigger value="query" className="h-[24px] px-3 text-[12px]">Query</TabsTrigger>
              <TabsTrigger value="visualization" className="h-[24px] px-3 text-[12px]">Visualization</TabsTrigger>
              <TabsTrigger value="settings" className="h-[24px] px-3 text-[12px]">Settings</TabsTrigger>
            </TabsList>

            <TabsContent value="query" className="flex flex-col gap-3 mt-3">
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <Label className="text-[11px] text-muted-foreground font-medium">
                    Query mode
                  </Label>
                  <FilterTabs
                    aria-label="Query mode"
                    value={queryMode}
                    onValueChange={setQueryMode}
                    options={[
                      { value: 'piped', label: 'Piped' },
                      { value: 'sql', label: 'SQL' },
                    ]}
                  />
                  {/* NAN-5612: the dataset a piped panel runs on, stored as the
                      query's leading `dataset=<name>` token. */}
                  {queryMode === 'piped' && (
                    <DatasetSelector
                      value={datasetOfQuery(query)}
                      onChange={(d) => setQuery(withDatasetPrefix(query, d))}
                    />
                  )}
                </div>
                {canAskAi && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => setShowAiInput(!showAiInput)}
                    className="h-8 gap-1.5"
                  >
                    <PivtIcon className="w-3.5 h-3.5" />
                    Ask pivt
                  </Button>
                )}
              </div>

              {showAiInput && canAskAi && (
                <div className="rounded-md border border-border p-3 flex flex-col gap-2">
                  <div className="flex items-center gap-1.5">
                    <PivtIcon className="w-[12px] h-[12px] text-primary" />
                    <Label className="text-[11px] text-foreground font-medium">
                      Describe what you want to query
                    </Label>
                  </div>
                  <Textarea
                    value={aiPrompt}
                    onChange={e => setAiPrompt(e.target.value)}
                    placeholder="e.g., Top 10 source IPs with failed login attempts in the last 24h"
                    className="text-[12px] min-h-[72px] resize-none"
                  />
                  {aiError && (
                    <p className="text-[11.5px] text-destructive flex items-center gap-1.5">
                      <CircleAlert className="w-[11px] h-[11px]" />
                      {aiError}
                    </p>
                  )}
                  <div className="flex justify-end gap-2">
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-8"
                      onClick={() => {
                        setShowAiInput(false);
                        setAiPrompt('');
                        setAiError(null);
                      }}
                    >
                      Cancel
                    </Button>
                    <Button
                      size="sm"
                      className="h-8 gap-1.5"
                      onClick={handleAskAi}
                      disabled={!aiPrompt.trim() || aiLoading}
                    >
                      {aiLoading ? (
                        <>
                          <LoadingIcon variant="stripes" className="w-[12px] h-[12px]" />
                          Generating…
                        </>
                      ) : (
                        <>
                          <PivtIcon className="w-[12px] h-[12px]" />
                          Generate query
                        </>
                      )}
                    </Button>
                  </div>
                </div>
              )}

              <div className="flex flex-col gap-1.5">
                <Label className="text-[11px] text-muted-foreground font-medium">
                  Query
                </Label>
                <div data-testid="panel-editor-query">
                <QueryEditor
                  value={query}
                  onChange={setQuery}
                  language={queryMode === 'sql' ? 'sql' : 'npl'}
                  placeholder={queryMode === 'piped'
                    ? 'metadata.log_source="apache_access" | stats count by http_response.code'
                    : placeholders.sql
                  }
                  minHeight={120}
                  maxHeight={300}
                  onSubmit={() => query.trim() && setShowTestModal(true)}
                />
                </div>
                {queryMode === 'sql' && (
                  <p className="text-[11px] leading-relaxed text-muted-foreground">
                    Raw SQL runs on ClickHouse or via DuckDB on nano/spool. Add{' '}
                    <code className="font-mono text-[11px] text-foreground">
                      $__timeFilter(timestamp)
                    </code>{' '}
                    to <span className="font-mono">WHERE</span> (or{' '}
                    <code className="font-mono text-[11px] text-foreground">
                      $__timeFrom
                    </code>
                    {' / '}
                    <code className="font-mono text-[11px] text-foreground">
                      $__timeTo
                    </code>
                    ) so the query respects the dashboard time picker.
                  </p>
                )}
              </div>
              <div className="flex items-center gap-3">
                <Button
                  variant="outline"
                  size="sm"
                  className="h-8 gap-1.5"
                  onClick={() => setShowTestModal(true)}
                  disabled={!query.trim()}
                >
                  <FlaskConical className="w-[12px] h-[12px]" />
                  Test query
                </Button>
                {queryTestResult.status !== 'idle' && (
                  <div className={`flex items-center gap-1.5 text-[11.5px] ${
                    queryTestResult.status === 'success' ? 'text-success' : 'text-destructive'
                  }`}>
                    {queryTestResult.status === 'success' && <CircleCheck className="w-[12px] h-[12px]" />}
                    {queryTestResult.status === 'error' && <CircleAlert className="w-[12px] h-[12px]" />}
                    <span>
                      {queryTestResult.message}
                      {queryTestResult.rowCount !== undefined && ` (${queryTestResult.rowCount.toLocaleString()} rows)`}
                      {queryTestResult.executionTime !== undefined && ` in ${queryTestResult.executionTime}ms`}
                    </span>
                  </div>
                )}
              </div>
            </TabsContent>

            <TabsContent value="visualization" className="flex flex-col gap-4 mt-3">
              <div className="flex flex-col gap-1.5">
                <Label className="text-[11px] text-muted-foreground font-medium">
                  Visualization type
                </Label>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5">
                  {VISUALIZATION_TYPES.map(type => {
                    const selected = visualizationType === type.value;
                    return (
                      <button
                        key={type.value}
                        type="button"
                        data-testid={`viz-type-${type.value}`}
                        aria-pressed={selected}
                        onClick={() => handleVisualizationTypeChange(type.value)}
                        className={`px-2 py-2 rounded-md border transition-colors text-left ${
                          selected
                            ? 'border-primary bg-primary/10'
                            : 'border-border hover:border-primary/40 hover:bg-foreground/[0.03]'
                        }`}
                      >
                        <div className="flex items-center gap-1.5 mb-0.5">
                          <span className={selected ? 'text-primary' : 'text-muted-foreground'}>
                            {type.icon}
                          </span>
                          <span className={`text-[12px] font-semibold ${
                            selected ? 'text-primary' : 'text-foreground'
                          }`}>
                            {type.label}
                          </span>
                        </div>
                        <p className="text-[11px] text-muted-foreground leading-[1.35]">{type.description}</p>
                      </button>
                    );
                  })}
                </div>
              </div>
              <VisualizationConfigEditor
                type={visualizationType}
                config={visualizationConfig}
                onChange={updateVisualizationConfig}
                treePlaceholders={{ parent: placeholders.treeParent, child: placeholders.treeChild }}
              />
            </TabsContent>

            <TabsContent value="settings" className="flex flex-col gap-4 mt-3">
              <div className="flex flex-col gap-1.5">
                <Label className="text-[11px] text-muted-foreground font-medium">
                  Time range
                </Label>
                <div className="flex items-center gap-2 flex-wrap">
                  <Select value={timeRangeMode} onValueChange={v => setTimeRangeMode(v as 'dashboard' | 'custom')}>
                    <SelectTrigger className="h-8 w-[200px] text-[12px] gap-1.5">
                      <Clock className="w-[12px] h-[12px] text-muted-foreground" />
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="dashboard">Use dashboard time</SelectItem>
                      <SelectItem value="custom">Custom time range</SelectItem>
                    </SelectContent>
                  </Select>
                  {timeRangeMode === 'custom' && (
                    <div className="[&_button]:h-8 [&_button]:text-[12px]">
                      <DateTimeRangePicker value={customTimeRange} onChange={setCustomTimeRange} />
                    </div>
                  )}
                </div>
              </div>
              <div className="flex flex-col gap-1.5">
                <div className="flex items-center gap-3">
                  <Label className="text-[11px] text-muted-foreground font-medium">
                    Enable <Term id="drilldown">drilldown</Term>
                  </Label>
                  <Switch
                    checked={queryMode === 'sql' || isObsMetric ? false : drilldownEnabled}
                    disabled={queryMode === 'sql' || isObsMetric}
                    onCheckedChange={setDrilldownEnabled}
                  />
                </div>
                {queryMode === 'sql' && (
                  <p className="text-[11px] text-muted-foreground">
                    Click-to-drilldown is available for piped <Term id="npl">nPL</Term> panels.
                  </p>
                )}
                {drilldownEnabled && queryMode !== 'sql' && !isObsMetric && (
                  <div className="flex flex-col gap-1.5 mt-1">
                    <Label className="text-[11px] text-muted-foreground font-medium">
                      Custom drilldown query (optional)
                    </Label>
                    <Input
                      value={drilldownTemplate}
                      onChange={e => setDrilldownTemplate(e.target.value)}
                      placeholder="e.g., metadata.log_source=$log_source http_response.code=$value"
                      className="h-8 text-[12px] font-mono"
                    />
                  </div>
                )}
              </div>
            </TabsContent>
          </Tabs>
        </div>

    </DetailSheet>

      <QueryTestModal
        open={showTestModal}
        onOpenChange={setShowTestModal}
        query={query}
        queryMode={queryMode}
        visualizationType={visualizationType}
        visualizationConfig={effectiveVisualizationConfig}
        variables={variables}
        onTestResult={handleTestResult}
      />

    {/* DSH47: confirm before discarding an edited panel (Escape / overlay / Cancel). */}
    <ConfirmDialog
      open={showDiscardConfirm}
      onOpenChange={setShowDiscardConfirm}
      variant="danger"
      title="Discard panel changes?"
      description="Unsaved changes will be lost."
      confirmLabel="Discard changes"
      cancelLabel="Keep editing"
      onConfirm={() => {
        setShowDiscardConfirm(false);
        onCancel();
      }}
    />
    </>
  );
}

interface VisualizationConfigEditorProps {
  type: VisualizationType;
  config: VisualizationConfig;
  onChange: (key: string, value: unknown) => void;
  /** Tree parent/child field examples in the active schema's names. */
  treePlaceholders: { parent: string; child: string };
}

// Shared row chrome for the per-viz config: label + control on one line
function ConfigRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center gap-3 min-h-8">
      <Label className="w-[140px] shrink-0 text-[11px] text-muted-foreground font-medium">
        {label}
      </Label>
      {children}
    </div>
  );
}

function ConfigField({ label, children, hint }: { label: string; children: React.ReactNode; hint?: string }) {
  return (
    <div className="flex flex-col gap-1.5">
      <Label className="text-[11px] text-muted-foreground font-medium">
        {label}
      </Label>
      {children}
      {hint && <p className="text-[11px] text-muted-foreground">{hint}</p>}
    </div>
  );
}

function VisualizationConfigEditor({ type, config, onChange, treePlaceholders }: VisualizationConfigEditorProps) {
  switch (type) {
    case 'bar':
      return (
        <div className="flex flex-col gap-3">
          <ConfigRow label="Orientation">
            <Select value={config.orientation || 'vertical'} onValueChange={v => onChange('orientation', v)}>
              <SelectTrigger className="h-8 w-[140px] text-[12px]"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="vertical">Vertical</SelectItem>
                <SelectItem value="horizontal">Horizontal</SelectItem>
              </SelectContent>
            </Select>
          </ConfigRow>
          <ConfigRow label="Stacked">
            <Switch checked={config.stacked || false} onCheckedChange={v => onChange('stacked', v)} />
          </ConfigRow>
        </div>
      );
    case 'line':
      return (
        <div className="flex flex-col gap-3">
          <ConfigRow label="Show points">
            <Switch checked={config.showPoints !== false} onCheckedChange={v => onChange('showPoints', v)} />
          </ConfigRow>
          <ConfigRow label="Smooth lines">
            <Switch checked={config.smooth || false} onCheckedChange={v => onChange('smooth', v)} />
          </ConfigRow>
        </div>
      );
    case 'area':
      return (
        <div className="flex flex-col gap-3">
          <ConfigRow label="Smooth lines">
            <Switch checked={config.smooth || false} onCheckedChange={v => onChange('smooth', v)} />
          </ConfigRow>
          <ConfigRow label="Stacked">
            <Switch checked={config.stacked || false} onCheckedChange={v => onChange('stacked', v)} />
          </ConfigRow>
          <ConfigField label="Fill opacity">
            <Input
              type="number" min="0" max="1" step="0.1"
              value={typeof config.fillOpacity === 'number' && Number.isFinite(config.fillOpacity) ? config.fillOpacity : ''}
              placeholder="0.3"
              onChange={e => {
                const raw = e.target.value.trim();
                if (raw === '') {
                  onChange('fillOpacity', undefined);
                  return;
                }
                const parsed = parseFloat(raw);
                if (Number.isFinite(parsed)) {
                  onChange('fillOpacity', Math.min(1, Math.max(0, parsed)));
                }
              }}
              className="h-8 w-[100px] text-[12px]"
            />
          </ConfigField>
        </div>
      );
    case 'pie':
      return (
        <div className="flex flex-col gap-3">
          <ConfigRow label="Show labels">
            <Switch checked={config.showLabels === true} onCheckedChange={v => onChange('showLabels', v)} />
          </ConfigRow>
          <ConfigRow label="Donut style">
            <Switch checked={config.donut !== false} onCheckedChange={v => onChange('donut', v)} />
          </ConfigRow>
        </div>
      );
    case 'table':
      return (
        <div className="flex flex-col gap-3">
          <ConfigField label="Page size">
            <NumberInput
              min={5}
              max={100}
              value={config.pageSize ?? 10}
              onChange={v => onChange('pageSize', v)}
              className="h-8 w-[100px] text-[12px]"
            />
          </ConfigField>
        </div>
      );
    case 'single_value':
      return (
        <div className="flex flex-col gap-3">
          <ConfigField label="Unit">
            <Input
              value={config.unit || ''}
              onChange={e => onChange('unit', e.target.value)}
              placeholder="e.g., ms, %, events"
              className="h-8 w-[140px] text-[12px]"
            />
          </ConfigField>
          <ConfigRow label="Show trend">
            <Switch checked={config.showTrend || false} onCheckedChange={v => onChange('showTrend', v)} />
          </ConfigRow>
          {config.showTrend && (
            <ConfigRow label="Trend colors">
              <Select
                value={config.trendColorMode || 'neutral'}
                onValueChange={v => onChange('trendColorMode', v)}
              >
                <SelectTrigger className="h-8 w-[160px] text-[12px]"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="neutral">Neutral</SelectItem>
                  <SelectItem value="negative_up">Up is bad (alerts/errors)</SelectItem>
                  <SelectItem value="positive_up">Up is good (health/throughput)</SelectItem>
                </SelectContent>
              </Select>
            </ConfigRow>
          )}
        </div>
      );
    case 'timeline':
      return (
        <div className="flex flex-col gap-3">
          <ConfigField label="Bucket size">
            <Select value={config.bucketSize || 'auto'} onValueChange={v => onChange('bucketSize', v)}>
              <SelectTrigger className="h-8 w-[140px] text-[12px]"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="auto">Auto</SelectItem>
                <SelectItem value="1m">1 minute</SelectItem>
                <SelectItem value="5m">5 minutes</SelectItem>
                <SelectItem value="15m">15 minutes</SelectItem>
                <SelectItem value="1h">1 hour</SelectItem>
                <SelectItem value="1d">1 day</SelectItem>
              </SelectContent>
            </Select>
          </ConfigField>
          <ConfigRow label="Smooth lines">
            <Switch checked={config.smooth !== false} onCheckedChange={v => onChange('smooth', v)} />
          </ConfigRow>
        </div>
      );
    case 'tree':
      return (
        <div className="flex flex-col gap-3">
          <ConfigField label="Parent field">
            <Input
              value={config.parentField || ''}
              onChange={e => onChange('parentField', e.target.value)}
              placeholder={`e.g., ${treePlaceholders.parent}`}
              className="h-8 text-[12px] font-mono"
            />
          </ConfigField>
          <ConfigField label="Child field">
            <Input
              value={config.childField || ''}
              onChange={e => onChange('childField', e.target.value)}
              placeholder={`e.g., ${treePlaceholders.child}`}
              className="h-8 text-[12px] font-mono"
            />
          </ConfigField>
          <ConfigField label="Label field">
            <Input
              value={config.labelField || ''}
              onChange={e => onChange('labelField', e.target.value)}
              placeholder="e.g., process.name"
              className="h-8 text-[12px] font-mono"
            />
          </ConfigField>
        </div>
      );
    case 'ranked_bar':
      return (
        <div className="flex flex-col gap-3">
          <ConfigRow label="Orientation">
            <Select value={config.orientation || 'horizontal'} onValueChange={v => onChange('orientation', v)}>
              <SelectTrigger className="h-8 w-[140px] text-[12px]"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="horizontal">Horizontal</SelectItem>
                <SelectItem value="vertical">Vertical</SelectItem>
              </SelectContent>
            </Select>
          </ConfigRow>
          <ConfigRow label="Show percentages">
            <Switch checked={config.showPercent !== false} onCheckedChange={v => onChange('showPercent', v)} />
          </ConfigRow>
        </div>
      );
    case 'transaction':
      return (
        <div className="flex flex-col gap-3">
          <ConfigField
            label="Max events shown"
            hint="Maximum events to show per transaction card."
          >
            <NumberInput
              min={5}
              max={100}
              value={config.maxEventsShown ?? 20}
              onChange={v => onChange('maxEventsShown', v)}
              className="h-8 w-[100px] text-[12px]"
            />
          </ConfigField>
        </div>
      );
    case 'flow':
      return (
        <div className="flex flex-col gap-3">
          <ConfigField
            label="Flow type"
            hint="Auto-detect infers from query results."
          >
            <Select value={config.flowType || 'auto'} onValueChange={v => onChange('flowType', v)}>
              <SelectTrigger className="h-8 w-[160px] text-[12px]"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="auto">Auto-detect</SelectItem>
                <SelectItem value="funnel">Funnel</SelectItem>
                <SelectItem value="sequence">Sequence</SelectItem>
              </SelectContent>
            </Select>
          </ConfigField>
        </div>
      );
    default:
      return null;
  }
}

export default PanelEditor;
