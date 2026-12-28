// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * QueryTestModal Component
 *
 * Enhanced query testing modal for dashboard panels.
 * Shows actual visualization preview of query results.
 * Provides:
 * - Date range picker with presets
 * - Actual visualization preview (bar, line, table, etc.)
 * - Execution metrics (time, row count)
 * - Query validation feedback
 */

import { useEffect, useRef, useState, useCallback, useMemo } from 'react';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { Notice } from '@/components/ui/notice';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Play,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { subHours, subDays } from 'date-fns';
import { api } from '@/lib/api';
import type { VisualizationType, VisualizationConfig } from '@/lib/api';
import { VisualizationRenderer } from './VisualizationRenderer';
import { substituteVariables } from './variable-substitution';
import { useDeploymentFlags } from '@/hooks/use-air-gap';

interface QueryTestModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  query: string;
  queryMode: 'piped' | 'sql';
  /** Visualization type to preview */
  visualizationType: VisualizationType;
  /** Visualization configuration */
  visualizationConfig?: VisualizationConfig;
  /** Variable values to substitute in query - if empty, $var patterns get replaced with * */
  variables?: Record<string, string>;
  onTestResult?: (result: {
    valid: boolean;
    rowCount?: number;
    executionTime?: number;
    error?: string;
  }) => void;
}

// Time range presets
const TIME_PRESETS = [
  { label: 'Last 1 hour', value: '1h', getRange: () => ({ start: subHours(new Date(), 1), end: new Date() }) },
  { label: 'Last 4 hours', value: '4h', getRange: () => ({ start: subHours(new Date(), 4), end: new Date() }) },
  { label: 'Last 24 hours', value: '24h', getRange: () => ({ start: subDays(new Date(), 1), end: new Date() }) },
  { label: 'Last 7 days', value: '7d', getRange: () => ({ start: subDays(new Date(), 7), end: new Date() }) },
];

export function QueryTestModal({
  open,
  onOpenChange,
  query,
  queryMode,
  visualizationType,
  visualizationConfig,
  variables,
  onTestResult,
}: QueryTestModalProps) {
  const { storageEngine } = useDeploymentFlags();
  const [timePreset, setTimePreset] = useState('24h');
  const [testing, setTesting] = useState(false);
  const [testError, setTestError] = useState<string | null>(null);
  const [testData, setTestData] = useState<{
    results: Record<string, unknown>[];
    totalCount: number;
    executionTime: number;
    columnOrder?: string[];
    query: string;
  } | null>(null);
  const testSeqRef = useRef(0);

  // Clear stale preview results whenever the modal opens/closes or the query /
  // queryMode / visualizationType changes, and invalidate any in-flight request
  // (including on unmount).
  useEffect(() => {
    testSeqRef.current += 1;
    setTestData(null);
    setTestError(null);
    setTesting(false);
    return () => {
      testSeqRef.current += 1;
    };
  }, [open, query, queryMode, visualizationType]);

  // Get time range from preset
  const getTimeRange = useCallback(() => {
    const preset = TIME_PRESETS.find(p => p.value === timePreset);
    if (!preset) return TIME_PRESETS[2].getRange(); // Default to 24h
    return preset.getRange();
  }, [timePreset]);

  const handleRunTest = useCallback(async () => {
    if (!query.trim()) return;

    const seq = ++testSeqRef.current;
    const range = getTimeRange();
    const timeRange = {
      start: range.start.toISOString(),
      end: range.end.toISOString(),
    };

    // Substitute variables client-side with the SHARED module (CONTRACT 5) so
    // the preview matches exactly what the saved dashboard view runs across both
    // piped (nPL) and SQL query modes (dialect-aware: DuckDB vs ClickHouse).
    // If SQL mode runs before deployment flags hydrate, defer substitution to
    // the server so it uses its authoritative SQL dialect.
    const deferSqlToServer = queryMode === 'sql' && storageEngine === undefined;
    const sqlDialect = storageEngine === 'nanostore' ? 'duckdb' : 'clickhouse';
    const substitutedQuery = deferSqlToServer
      ? query
      : substituteVariables(query, variables ?? {}, Object.keys(variables ?? {}), queryMode, sqlDialect);

    try {
      setTestError(null);
      setTestData(null);
      setTesting(true);

      // Use panelQuery API with bypass_cache=true so editor previews always test live results.
      const response = await api.panelQuery({
        query: substitutedQuery,
        query_mode: queryMode,
        time_range: timeRange,
        bypass_cache: true,
        variables: deferSqlToServer ? variables : undefined,
      });
      if (testSeqRef.current !== seq) return;

      const meta = response as typeof response & { column_order?: string[] };

      setTestData({
        results: response.results,
        totalCount: response.total_count,
        executionTime: response.execution_time_ms,
        columnOrder: meta.column_order,
        query: substitutedQuery,
      });

      onTestResult?.({
        valid: true,
        rowCount: response.total_count,
        executionTime: response.execution_time_ms,
      });
    } catch (err: unknown) {
      if (testSeqRef.current !== seq) return;
      const errorMsg = (err as Error).message || 'Query execution failed';
      setTestError(errorMsg);
      onTestResult?.({ valid: false, error: errorMsg });
    } finally {
      if (testSeqRef.current === seq) {
        setTesting(false);
      }
    }
  }, [query, queryMode, storageEngine, getTimeRange, onTestResult, variables]);

  // Transform results for VisualizationRenderer
  const vizData = useMemo(() => {
    if (!testData?.results.length) return [];
    return testData.results;
  }, [testData]);

  return (
    <DetailSheet
      open={open}
      onOpenChange={onOpenChange}
      size="lg"
      title="Preview panel"
      description={`Run the query and preview the ${visualizationType} visualization.`}
      bodyClassName="flex flex-col p-0"
      subheader={
        <div className="flex items-center gap-3 py-1">
          <Label className="text-[11px] text-muted-foreground font-medium">
            Time range
          </Label>
          <Select value={timePreset} onValueChange={setTimePreset}>
            <SelectTrigger className="h-8 w-[140px] text-[12px]">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {TIME_PRESETS.map(preset => (
                <SelectItem key={preset.value} value={preset.value}>
                  {preset.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Button
            size="sm"
            className="h-8 gap-1.5"
            onClick={handleRunTest}
            disabled={testing || !query.trim()}
          >
            {testing ? <LoadingIcon variant="stripes" className="w-[12px] h-[12px]" /> : <Play className="w-[12px] h-[12px]" />}
            Run preview
          </Button>

          {testData && (
            <div className="flex items-center gap-3 text-[11px] tabular-nums text-muted-foreground">
              <span>{testData.totalCount.toLocaleString()} rows</span>
              <span>{testData.executionTime}ms</span>
            </div>
          )}
        </div>
      }
    >
        <div className="flex-1 min-h-[400px] overflow-auto">
          {testError && (
            <Notice tone="danger" role="alert" className="mx-6 my-4 break-all">{testError}</Notice>
          )}

          {testing && (
            <div className="h-full flex items-center justify-center">
              <div className="flex flex-col items-center gap-2 text-muted-foreground">
                <LoadingIcon variant="stripes" className="w-6 h-6 text-primary" />
                <p className="text-[12px]">Running query…</p>
              </div>
            </div>
          )}

          {testData && testData.results.length > 0 && !testing && (
            <div className="px-6 py-4 h-full">
              <VisualizationRenderer
                type={visualizationType}
                data={vizData}
                config={visualizationConfig || {}}
                columnOrder={testData.columnOrder}
                query={testData.query}
              />
            </div>
          )}

          {testData && testData.results.length === 0 && !testing && (
            <div className="h-full flex items-center justify-center">
              <p className="text-[12px] text-warning">
                No results. Widen the time range or adjust the query.
              </p>
            </div>
          )}

          {!testData && !testError && !testing && (
            <div className="h-full flex items-center justify-center">
              <div className="text-center flex flex-col items-center gap-2">
                <p className="text-[12px] text-muted-foreground">
                  Click <span className="font-semibold text-foreground">Run preview</span> to see how your panel will look.
                </p>
              </div>
            </div>
          )}
        </div>
    </DetailSheet>
  );
}

export default QueryTestModal;
