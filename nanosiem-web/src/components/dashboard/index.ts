// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Dashboard Components
 * 
 * Export all dashboard-related components for easy importing.
 */

export { Panel, type PanelProps, type PanelDataState, type DrilldownFilter } from './Panel';
export { VisualizationRenderer, type VisualizationRendererProps } from './VisualizationRenderer';
export { 
  GridLayout, 
  ResponsiveDashboardGrid,
  checkOverlap,
  validateNoOverlap,
  validateMinimumSize,
  type GridLayoutProps,
  type ResponsiveGridLayoutProps,
} from './GridLayout';
export { DashboardEditor, type DashboardEditorProps } from './DashboardEditor';
export { DashboardShareDialog } from './DashboardShareDialog';
export { PanelEditor, type PanelEditorProps } from './PanelEditor';
export { QueryTestModal } from './QueryTestModal';
export { AddToDashboardDialog, type AddToDashboardDialogProps } from './AddToDashboardDialog';
// NAN-1540: obs_metric widget renderer + metrics-explorer "add to dashboard" helpers.
export {
  ObsMetricWidget,
  type ObsMetricWidgetProps,
  rowsToMetricSeries,
  metricSeriesToRows,
} from './ObsMetricWidget';
export {
  buildMetricPanelConfig,
  addMetricToDashboard,
  type AddMetricToDashboardArgs,
} from './metric-widget';
export { VariableControls, type VariableControlsProps } from './VariableControls';
export { VariableEditor, type VariableEditorProps } from './VariableEditor';

// Drilldown utilities
export {
  extractGroupingFields,
  buildDrilldownContext,
  escapeFilterValue,
  constructFilterQuery,
  buildSearchUrlParams,
  buildSearchUrl,
  type DrilldownContext,
} from './drilldown';
