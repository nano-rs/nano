// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * AddToDashboardDialog Component
 * 
 * Dialog for adding search queries to dashboards.
 * Supports adding to existing dashboards or creating new ones.
 * 
 * Requirements: 7.2, 7.3
 */

import { useState, useCallback, useMemo, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { FormSheet } from '@/components/ui/detail-sheet';
import { Notice } from '@/components/ui/notice';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';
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
  LayoutDashboard,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { 
  useDashboards, 
  useCreateDashboard, 
  useUpdateDashboard,
} from '@/hooks/use-api';
import type { TimeRangeValue } from '@/hooks/use-api';
import type { 
  VisualizationType, 
  PanelConfig,
  DashboardLayout,
  LayoutItem,
} from '@/lib/api';
import { api } from '@/lib/api';
import { isDashboardConflictError } from '@/lib/api/dashboards';

export interface AddToDashboardDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  query: string;
  queryMode: 'piped' | 'sql';
  timeRange: TimeRangeValue;
}

const VISUALIZATION_TYPES: { value: VisualizationType; label: string; icon: React.ReactNode }[] = [
  { value: 'bar', label: 'Bar Chart', icon: <ChartColumn className="w-4 h-4" /> },
  { value: 'line', label: 'Line Chart', icon: <LineChart className="w-4 h-4" /> },
  { value: 'area', label: 'Area Chart', icon: <Activity className="w-4 h-4" /> },
  { value: 'pie', label: 'Pie Chart', icon: <PieChart className="w-4 h-4" /> },
  { value: 'table', label: 'Table', icon: <Table className="w-4 h-4" /> },
  { value: 'single_value', label: 'Single Value', icon: <Hash className="w-4 h-4" /> },
  { value: 'timeline', label: 'Timeline', icon: <Activity className="w-4 h-4" /> },
];

function generatePanelId(): string {
  return `panel-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
}

export function AddToDashboardDialog({
  open,
  onOpenChange,
  query,
  queryMode,
}: AddToDashboardDialogProps) {
  const navigate = useNavigate();
  const { data: dashboards, loading: loadingDashboards } = useDashboards();
  const { mutate: createDashboard, loading: creating } = useCreateDashboard();
  const { mutate: updateDashboard, loading: updating } = useUpdateDashboard();

  const [mode, setMode] = useState<'existing' | 'new'>('existing');
  const [selectedDashboardId, setSelectedDashboardId] = useState<string>('');
  const [newDashboardName, setNewDashboardName] = useState('');
  const [panelTitle, setPanelTitle] = useState('');
  const [visualizationType, setVisualizationType] = useState<VisualizationType>('bar');
  const [status, setStatus] = useState<'idle' | 'saving' | 'success' | 'error'>('idle');
  const [errorMessage, setErrorMessage] = useState<string>('');

  // Reset state when dialog opens
  useEffect(() => {
    if (open) {
      setMode(dashboards && dashboards.length > 0 ? 'existing' : 'new');
      setSelectedDashboardId(dashboards?.[0]?.id || '');
      setNewDashboardName('');
      setPanelTitle('');
      setVisualizationType('bar');
      setStatus('idle');
      setErrorMessage('');
    }
  }, [open, dashboards]);

  // Auto-select first dashboard when dashboards load
  useEffect(() => {
    if (dashboards && dashboards.length > 0 && !selectedDashboardId) {
      setSelectedDashboardId(dashboards[0].id);
    }
  }, [dashboards, selectedDashboardId]);

  const isValid = useMemo(() => {
    if (!panelTitle.trim()) return false;
    if (mode === 'existing' && !selectedDashboardId) return false;
    if (mode === 'new' && !newDashboardName.trim()) return false;
    return true;
  }, [mode, selectedDashboardId, newDashboardName, panelTitle]);

  const createPanelConfig = useCallback((): PanelConfig => {
    return {
      id: generatePanelId(),
      title: panelTitle.trim(),
      query: query,
      queryMode: queryMode,
      visualizationType: visualizationType,
      visualizationConfig: {},
      timeRangeMode: 'dashboard',
      drilldownEnabled: true,
    };
  }, [panelTitle, query, queryMode, visualizationType]);

  const handleAddToExistingDashboard = useCallback(async () => {
    if (!selectedDashboardId) return;

    setStatus('saving');
    setErrorMessage('');

    try {
      // Fetch the full dashboard to get existing panels and layout
      const fullDashboard = await api.getDashboard(selectedDashboardId);
      
      // Create the new panel
      const newPanel = createPanelConfig();
      
      // Get existing panels (ensure it's an array)
      const existingPanels: PanelConfig[] = Array.isArray(fullDashboard.panels) 
        ? fullDashboard.panels 
        : [];
      
      // Get existing layout items
      const existingLayout = fullDashboard.layout || { columns: 12, rowHeight: 80, items: [] };
      const existingItems: LayoutItem[] = Array.isArray(existingLayout.items) 
        ? existingLayout.items 
        : [];
      
      // Calculate position for new panel (place at bottom)
      // Find the maximum y + h to place the new panel below all existing panels
      let maxY = 0;
      for (const item of existingItems) {
        const itemBottom = (item.y || 0) + (item.h || 4);
        if (itemBottom > maxY) {
          maxY = itemBottom;
        }
      }
      
      // Create layout item for the new panel
      const newLayoutItem: LayoutItem = {
        i: newPanel.id,
        x: 0,
        y: maxY,
        w: 6,
        h: 4,
        minW: 2,
        minH: 2,
      };
      
      // Merge panels and layout items, preserving existing layout metadata
      // (variables, defaultTimeRange, autoRun, etc.) so Add-to-Dashboard never
      // wipes dashboard configuration.
      const updatedPanels = [...existingPanels, newPanel];
      const updatedLayout: DashboardLayout = {
        ...existingLayout,
        columns: existingLayout.columns || 12,
        rowHeight: existingLayout.rowHeight || 80,
        items: [...existingItems, newLayoutItem],
      };

      // Update the dashboard with merged panels, preserved layout, and
      // optimistic-concurrency precondition so concurrent edits yield 409
      // instead of silently clobbering.
      await updateDashboard({
        id: selectedDashboardId,
        data: {
          panels: updatedPanels,
          layout: updatedLayout,
          expected_updated_at: fullDashboard.updated_at,
        },
      });

      setStatus('success');
      
      // Navigate to the dashboard after a brief delay
      setTimeout(() => {
        onOpenChange(false);
        navigate(`/dashboards/${selectedDashboardId}`);
      }, 1000);
    } catch (err) {
      setStatus('error');
      setErrorMessage(
        isDashboardConflictError(err)
          ? 'This dashboard changed while you had it open. Try adding again.'
          : err instanceof Error
            ? err.message
            : 'Failed to add panel to dashboard',
      );
    }
  }, [selectedDashboardId, createPanelConfig, updateDashboard, navigate, onOpenChange]);

  const handleCreateNewDashboard = useCallback(async () => {
    if (!newDashboardName.trim()) return;

    setStatus('saving');
    setErrorMessage('');

    try {
      const newPanel = createPanelConfig();
      
      const layout: DashboardLayout = {
        columns: 12,
        rowHeight: 80,
        items: [{
          i: newPanel.id,
          x: 0,
          y: 0,
          w: 6,
          h: 4,
          minW: 2,
          minH: 2,
        }],
      };

      const dashboard = await createDashboard({
        name: newDashboardName.trim(),
        description: `Created from search query`,
        layout,
        panels: [newPanel],
        visibility: 'private',
      });

      setStatus('success');
      
      // Navigate to the new dashboard after a brief delay
      setTimeout(() => {
        onOpenChange(false);
        navigate(`/dashboards/${dashboard.id}`);
      }, 1000);
    } catch (err) {
      setStatus('error');
      setErrorMessage(err instanceof Error ? err.message : 'Failed to create dashboard');
    }
  }, [newDashboardName, createPanelConfig, createDashboard, navigate, onOpenChange]);

  const handleSave = useCallback(() => {
    if (mode === 'existing') {
      handleAddToExistingDashboard();
    } else {
      handleCreateNewDashboard();
    }
  }, [mode, handleAddToExistingDashboard, handleCreateNewDashboard]);

  const isLoading = creating || updating || status === 'saving';

  return (
    <FormSheet
      open={open}
      onOpenChange={onOpenChange}
      size="md"
      title="Add to dashboard"
      description="Save this search as a dashboard panel."
      onSubmit={() => handleSave()}
      submitOnEnter={false}
      submitDisabled={!isValid || status === 'success'}
      pending={isLoading}
      submitLabel={
        isLoading
          ? mode === 'new' ? 'Creating…' : 'Adding…'
          : mode === 'new' ? 'Create dashboard' : 'Add panel'
      }
    >
        <div className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label className="text-[11px] text-muted-foreground font-medium">
              Panel title
            </Label>
            <Input
              value={panelTitle}
              onChange={e => setPanelTitle(e.target.value)}
              placeholder="Enter a title for this panel"
              className="h-8 text-[12.5px]"
            />
          </div>

          <div className="flex flex-col gap-1.5">
            <Label className="text-[11px] text-muted-foreground font-medium">
              Visualization type
            </Label>
            <Select value={visualizationType} onValueChange={v => setVisualizationType(v as VisualizationType)}>
              <SelectTrigger className="h-8 text-[12.5px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {VISUALIZATION_TYPES.map(type => (
                  <SelectItem key={type.value} value={type.value}>
                    <div className="flex items-center gap-2">
                      <span className="text-muted-foreground">{type.icon}</span>
                      <span>{type.label}</span>
                    </div>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label className="text-[11px] text-muted-foreground font-medium">
              Destination
            </Label>
            <RadioGroup value={mode} onValueChange={v => setMode(v as 'existing' | 'new')} className="flex flex-col gap-1.5">
              <div
                className={`flex items-center gap-2 px-3 py-2 rounded-md border transition-colors ${
                  mode === 'existing' ? 'border-primary bg-primary/5' : 'border-border hover:border-primary/40'
                } ${(!dashboards || dashboards.length === 0) ? 'opacity-50' : 'cursor-pointer'}`}
                onClick={() => {
                  if (dashboards && dashboards.length > 0) setMode('existing');
                }}
              >
                <RadioGroupItem
                  value="existing"
                  id="existing"
                  disabled={!dashboards || dashboards.length === 0}
                  className="border-border"
                />
                <Label htmlFor="existing" className="text-[12.5px] font-semibold text-foreground cursor-pointer">
                  Add to existing dashboard
                </Label>
              </div>
              <div
                className={`flex items-center gap-2 px-3 py-2 rounded-md border cursor-pointer transition-colors ${
                  mode === 'new' ? 'border-primary bg-primary/5' : 'border-border hover:border-primary/40'
                }`}
                onClick={() => setMode('new')}
              >
                <RadioGroupItem value="new" id="new" className="border-border" />
                <Label htmlFor="new" className="text-[12.5px] font-semibold text-foreground cursor-pointer">
                  Create new dashboard
                </Label>
              </div>
            </RadioGroup>
          </div>

          {mode === 'existing' && (
            <div className="flex flex-col gap-1.5">
              <Label className="text-[11px] text-muted-foreground font-medium">
                Select dashboard
              </Label>
              {loadingDashboards ? (
                <div className="flex items-center gap-2 text-[11.5px] text-muted-foreground">
                  <LoadingIcon variant="stripes" className="w-[12px] h-[12px]" />
                  Loading dashboards…
                </div>
              ) : dashboards && dashboards.length > 0 ? (
                <Select value={selectedDashboardId} onValueChange={setSelectedDashboardId}>
                  <SelectTrigger className="h-8 text-[12.5px]">
                    <SelectValue placeholder="Select a dashboard" />
                  </SelectTrigger>
                  <SelectContent>
                    {dashboards.map(dashboard => (
                      <SelectItem key={dashboard.id} value={dashboard.id}>
                        <div className="flex items-center gap-2">
                          <LayoutDashboard className="w-[12px] h-[12px] text-muted-foreground" />
                          <span>{dashboard.name}</span>
                          <span className="text-[11px] text-muted-foreground">
                            ({dashboard.panel_count} panels)
                          </span>
                        </div>
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              ) : (
                <p className="text-[11.5px] text-muted-foreground">
                  No dashboards available. Create a new one.
                </p>
              )}
            </div>
          )}

          {mode === 'new' && (
            <div className="flex flex-col gap-1.5">
              <Label className="text-[11px] text-muted-foreground font-medium">
                Dashboard name
              </Label>
              <Input
                value={newDashboardName}
                onChange={e => setNewDashboardName(e.target.value)}
                placeholder="Enter dashboard name"
                className="h-8 text-[12.5px]"
              />
            </div>
          )}

          <div className="flex flex-col gap-1.5">
            <Label className="text-[11px] text-muted-foreground font-medium">
              Query
            </Label>
            <div className="rounded-md border border-border bg-foreground/[0.03] px-3 py-2">
              <code className="font-mono text-[11.5px] text-foreground break-all leading-[1.5]">
                {query.length > 200 ? `${query.substring(0, 200)}…` : query}
              </code>
            </div>
          </div>

          {status === 'success' && <Notice tone="success" role="status">Panel added. Redirecting…</Notice>}
          {status === 'error' && errorMessage && <Notice tone="danger" role="alert">{errorMessage}</Notice>}
        </div>
    </FormSheet>
  );
}

export default AddToDashboardDialog;
