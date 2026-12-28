// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-510 — LookupTableView (slice 3).
// PR 1: outer shell + density tokens (header / cards / grid).
// PR 2: right Details inspector with show/hide toggle (Source / Stats /
//       Ownership / Usage / Danger zone). Owner wired (NAN-514); Usage
//       wired (NAN-511).
// PR 3 (planned): Schema + Usage + History tabs, gated on NAN-511 / NAN-512.
// All cell-editing / ingestion / paste / search-by-key handlers from the
// pre-redesign page are preserved verbatim.
import { useState, useRef, useEffect, useCallback } from 'react';
import { Link, useParams, useNavigate } from 'react-router-dom';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useBreadcrumbTitle } from '@/hooks/useBreadcrumbTitle';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { SectionLabel } from '@/components/ui/section-label';
import { DetailSheet } from '@/components/ui/detail-sheet';
import {
  InspectorCard,
  InspectorFactGrid,
  InspectorField,
  MasterDetailLayout,
} from '@/components/ui/inspector-card';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { Button } from '@/components/ui/button';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { cn } from '@/lib/utils';
import {
  Key,
  Search,
  CircleAlert,
  Plus,
  X,
  ChevronLeft,
  ChevronRight,
  ClipboardPaste,
  RefreshCw,
  ChevronDown,
  Globe,
  Play,
  Trash2,
  Save,
  Clock,
  CircleCheck,
  XCircle,
  Download,
  PanelRight,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useToast } from '@/hooks/use-toast';
import { parseValueForType } from '@/lib/lookup-utils';
import { formatUTC, formatUTCCompact } from '@/lib/date-utils';
import { urlFirstRowIsHeader } from '@/lib/lookup-header';
import type { FileFormat, UpsertLookupIngestionRequest } from '@/lib/api';
import { lookupRowId } from '@/lib/api/types';
import { SourceTag, type LookupSource } from '@/components/lookup/shared';
import { InputGroup } from '@/components/ui/input-group';
import {
  useLookupTable,
  useLookupQuery,
  useLookupRows,
  useAddLookupRows,
  useUpdateLookupRow,
  useDeleteLookupRow,
  useDeleteLookupTable,
  useLookupIngestion,
  useLookupUsage,
  useUpsertLookupIngestion,
  useDeleteLookupIngestion,
  useTriggerLookupIngestion,
  useToggleLookupIngestion,
  useValidateCron,
} from '@/hooks/use-api';

const PAGE_SIZE = 50;

const CRON_PRESETS = [
  { label: 'Every hour', value: '0 * * * *' },
  { label: 'Every 6 hours', value: '0 */6 * * *' },
  { label: 'Daily at midnight', value: '0 0 * * *' },
  { label: 'Daily at 6 AM', value: '0 6 * * *' },
  { label: 'Weekly on Sunday', value: '0 0 * * 0' },
  { label: 'Monthly on 1st', value: '0 0 1 * *' },
];

const RUN_STATUS: Record<string, { label: string; tone: StatusTone }> = {
  success: { label: 'Success', tone: 'success' },
  failed: { label: 'Failed', tone: 'danger' },
  running: { label: 'Running', tone: 'info' },
};

function RunStatus({ status }: { status?: string }) {
  const meta = (status && RUN_STATUS[status]) || { label: 'Never run', tone: 'neutral' as const };
  return <StatusText tone={meta.tone} className="text-[12px]">{meta.label}</StatusText>;
}

function getStatusIcon(status?: string) {
  switch (status) {
    case 'success':
      return <CircleCheck className="w-3.5 h-3.5 text-success" strokeWidth={1.5} />;
    case 'failed':
      return <XCircle className="w-3.5 h-3.5 text-destructive" strokeWidth={1.5} />;
    case 'running':
      return <LoadingIcon variant="stripes" className="w-3.5 h-3.5 text-primary" strokeWidth={1.5} />;
    default:
      return <Clock className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />;
  }
}

function safeUrlOrigin(raw: string): string | null {
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

export function LookupTableView() {
  const { name } = useParams<{ name: string }>();
  const navigate = useNavigate();
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const canCreate = hasPermission('lookup:create');
  const canEdit = hasPermission('lookup:edit');
  const canDelete = hasPermission('lookup:delete');
  const canReplace = canCreate && canEdit;
  const canViewDetections = hasPermission('detections:view');
  const { data: table, loading: tableLoading, refetch: refetchTable } = useLookupTable(name);

  useDocumentTitle(table?.name || name || 'Lookup Table', [table?.id]);
  useBreadcrumbTitle(table?.name || name);

  const [page, setPage] = useState(1);
  const { data: rowsPage, loading: rowsLoading, refetch: refetchRows } = useLookupRows(name, page, PAGE_SIZE);
  // NAN-511: rules referencing this table — gated on detections:view (backend requires it).
  const { data: usage } = useLookupUsage(canViewDetections ? name : undefined);
  const { mutate: queryLookup, loading: queryLoading } = useLookupQuery();
  const { mutate: addRows } = useAddLookupRows();
  const { mutate: updateRow } = useUpdateLookupRow();
  const { mutate: deleteRowMutate } = useDeleteLookupRow();

  // Ingestion state
  const { data: ingestion, loading: ingestionLoading, refetch: refetchIngestion } = useLookupIngestion(name);

  usePivtPage({
    icon: 'Grid',
    getContext: () => ({
      pageKey: 'lookup-tables',
      title: `Lookup Table · ${table?.name || name || ''}`,
      entity: name ? { kind: 'lookup_table', id: table?.id ?? name, name: table?.name ?? name } : undefined,
      facts: [
        { label: 'table', value: table?.name ?? name ?? '' },
        ...(table ? [{ label: 'rows', value: table.row_count.toLocaleString() }] : []),
        ...(table?.columns ? [{ label: 'columns', value: table.columns.map((c) => c.name).slice(0, 6).join(', ') }] : []),
        ...(ingestion ? [{ label: 'refresh', value: `${ingestion.cron_expression} · ${ingestion.last_run_status ?? 'never run'}` }] : []),
      ],
      data: {
        table: table
          ? {
              id: table.id,
              name: table.name,
              description: table.description ?? null,
              row_count: table.row_count,
              primary_key: table.primary_key ?? null,
              columns: (table.columns ?? []).slice(0, 20).map((c) => ({ name: c.name, data_type: c.data_type })),
            }
          : null,
        rules_using_table: (usage ?? []).slice(0, 10).map((r) => ({ id: r.rule_id, name: r.rule_name })),
        ingestion: ingestion
          ? {
              enabled: ingestion.enabled,
              cron_expression: ingestion.cron_expression,
              last_run_status: ingestion.last_run_status ?? null,
              last_run_error: ingestion.last_run_error ?? null,
            }
          : null,
      },
    }),
    suggestions: [
      `Write an nPL query that enriches events with lookup("${table?.name ?? name ?? ''}")`,
      'Which detection rules reference this lookup table?',
    ],
  });
  const { mutate: upsertIngestion, loading: savingIngestion } = useUpsertLookupIngestion();
  const { mutate: deleteIngestion } = useDeleteLookupIngestion();
  const { mutate: triggerIngestion, loading: triggering } = useTriggerLookupIngestion();
  const { mutate: toggleIngestion } = useToggleLookupIngestion();
  const { mutate: validateCronMutate } = useValidateCron();

  const [ingestionOpen, setIngestionOpen] = useState(false);
  const [ingestionForm, setIngestionForm] = useState<{
    url: string;
    cron_expression: string;
    format: FileFormat;
    mode: 'replace' | 'append';
    enabled: boolean;
    hasHeader: boolean;
    detach_connection: boolean;
    auth_headers: Array<{ key: string; value: string }>;
    auth_headers_modified: boolean;
  } | null>(null);
  const [ingestionDirty, setIngestionDirty] = useState(false);
  const [ingestionHeaderEdited, setIngestionHeaderEdited] = useState(false);
  const [cronDescription, setCronDescription] = useState('');
  const [cronError, setCronError] = useState('');
  const [deleteIngestionDialog, setDeleteIngestionDialog] = useState(false);

  // Adjacent Details InspectorCard (NAN-6249). Closed by default so the lookup
  // data grid breathes full-width until the analyst opens Details.
  const [showInspector, setShowInspector] = useState(false);

  // Delete-table action (Danger zone in inspector)
  const { mutate: deleteTable } = useDeleteLookupTable();
  const [deleteTableDialog, setDeleteTableDialog] = useState(false);

  // Initialize ingestion form when data loads for the active table
  useEffect(() => {
    if (
      ingestion &&
      !ingestionForm &&
      (!ingestion.lookup_table_name || ingestion.lookup_table_name === name)
    ) {
      setIngestionHeaderEdited(ingestion.parser_config.has_header != null);
      setIngestionForm({
        url: ingestion.url,
        cron_expression: ingestion.cron_expression,
        format: ingestion.parser_config.format,
        hasHeader: ingestion.parser_config.has_header ?? ingestion.parser_config.csv_has_headers ?? true,
        mode: ingestion.destination.mode || 'replace',
        enabled: ingestion.enabled,
        detach_connection: false,
        auth_headers: Object.entries(ingestion.auth_headers ?? {}).map(([key, value]) => ({ key, value })),
        auth_headers_modified: false,
      });
      setIngestionOpen(true);
    }
  }, [ingestion, ingestionForm, name]);

  const hasStoredVaultConnection = Boolean(ingestion?.connection_id);
  const isDetachingVaultConnection = Boolean(ingestionForm?.detach_connection);
  const savedIngestionOrigin = ingestion?.url ? safeUrlOrigin(ingestion.url) : null;
  const draftIngestionOrigin = ingestionForm ? safeUrlOrigin(ingestionForm.url) : null;
  const vaultOriginMismatch =
    hasStoredVaultConnection &&
    !isDetachingVaultConnection &&
    Boolean(ingestionForm?.url.trim()) &&
    (savedIngestionOrigin === null ||
      draftIngestionOrigin === null ||
      draftIngestionOrigin !== savedIngestionOrigin);

  const updateIngestionField = <K extends keyof NonNullable<typeof ingestionForm>>(key: K, value: NonNullable<typeof ingestionForm>[K]) => {
    setIngestionForm((prev) => prev ? { ...prev, [key]: value } : prev);
    setIngestionDirty(true);
  };

  const updateInlineAuthHeaders = (next: Array<{ key: string; value: string }>) => {
    setIngestionForm((prev) => prev ? { ...prev, auth_headers: next, auth_headers_modified: true } : prev);
    setIngestionDirty(true);
  };

  const handleCronChange = async (expression: string) => {
    updateIngestionField('cron_expression', expression);
    setCronError('');
    setCronDescription('');
    if (!expression) return;
    try {
      const result = await validateCronMutate(expression);
      if (result.valid) setCronDescription(result.description || '');
      else setCronError('Invalid cron expression');
    } catch { setCronError('Failed to validate'); }
  };

  const handleSaveIngestion = async () => {
    if (!name || !ingestionForm || vaultOriginMismatch) return;
    const cleanedHeaders: Record<string, string> = {};
    for (const row of ingestionForm.auth_headers) {
      const k = row.key.trim();
      if (k) cleanedHeaders[k] = row.value;
    }
    const shouldIncludeHeaders =
      ingestionForm.auth_headers_modified ||
      (!ingestion && Object.keys(cleanedHeaders).length > 0);
    // Never echo stale `connection_id` back on save: omitting `connection_id`
    // atomically preserves the stored DB binding server-side. Only send
    // `clear_connection_id: true` when the user explicitly detaches it.
    const request: UpsertLookupIngestionRequest = {
      url: ingestionForm.url,
      cron_expression: ingestionForm.cron_expression,
      ...(hasStoredVaultConnection && ingestionForm.detach_connection
        ? { clear_connection_id: true }
        : {}),
      ...(shouldIncludeHeaders ? { auth_headers: cleanedHeaders } : {}),
      parser_config: { format: ingestionForm.format, has_header: ingestionHeaderEdited ? ingestionForm.hasHeader : undefined },
      mode: ingestionForm.mode,
      enabled: ingestionForm.enabled,
    };
    try {
      await upsertIngestion({ name, request });
      toast({ title: 'Ingestion saved' });
      setIngestionDirty(false);
      setIngestionForm((prev) =>
        prev
          ? {
              ...prev,
              detach_connection: false,
              auth_headers_modified: false,
            }
          : prev,
      );
      refetchIngestion();
    } catch (err) {
      toast({ title: 'Failed to save ingestion', description: err instanceof Error ? err.message : 'Unknown error', variant: 'destructive' });
    }
  };

  const handleTriggerIngestion = async () => {
    if (!name) return;
    try {
      const result = await triggerIngestion(name);
      if (result.status === 'success') {
        toast({ title: 'Ingestion triggered', description: `${result.records_ingested ?? 0} records ingested` });
      } else {
        toast({ title: 'Ingestion failed', description: result.error || 'Unknown error', variant: 'destructive' });
      }
      refetchIngestion();
      refetchRows();
      refetchTable();
    } catch (err) {
      toast({ title: 'Failed to trigger', description: err instanceof Error ? err.message : 'Unknown error', variant: 'destructive' });
    }
  };

  const handleToggleIngestion = async () => {
    if (!name || !ingestion) return;
    try {
      await toggleIngestion({ name, enabled: !ingestion.enabled });
      toast({ title: ingestion.enabled ? 'Ingestion disabled' : 'Ingestion enabled' });
      setIngestionForm((prev) => prev ? { ...prev, enabled: !ingestion.enabled } : prev);
      refetchIngestion();
    } catch (err) {
      toast({ title: 'Failed to toggle', description: err instanceof Error ? err.message : 'Unknown error', variant: 'destructive' });
    }
  };

  const handleDeleteIngestion = async () => {
    if (!name) return;
    try {
      await deleteIngestion(name);
      toast({ title: 'Ingestion removed' });
      setDeleteIngestionDialog(false);
      setIngestionForm(null);
      setIngestionDirty(false);
      setIngestionHeaderEdited(false);
      refetchIngestion();
    } catch (err) {
      toast({ title: 'Failed to remove', description: err instanceof Error ? err.message : 'Unknown error', variant: 'destructive' });
    }
  };

  const startNewIngestion = () => {
    setIngestionHeaderEdited(false);
    setIngestionForm({
      url: '',
      cron_expression: '0 0 * * *',
      format: 'csv',
      mode: 'replace',
      enabled: true,
      hasHeader: true,
      detach_connection: false,
      auth_headers: [],
      auth_headers_modified: false,
    });
    setIngestionDirty(true);
    setIngestionOpen(true);
  };

  const handleDeleteTable = async () => {
    if (!name) return;
    try {
      await deleteTable(name);
      toast({ title: 'Lookup table deleted', description: name });
      navigate('/rules/lookup-tables');
    } catch (err) {
      toast({ title: 'Failed to delete', description: err instanceof Error ? err.message : 'Unknown error', variant: 'destructive' });
    }
  };

  const [searchValue, setSearchValue] = useState('');
  const [searchResult, setSearchResult] = useState<Record<string, unknown> | null>(null);
  const [searched, setSearched] = useState(false);
  const [notFound, setNotFound] = useState(false);

  // Grid interaction state
  const [activeCell, setActiveCell] = useState<{ rowIdx: number; col: string } | null>(null);
  const [editValue, setEditValue] = useState('');
  const cellInputRef = useRef<HTMLInputElement>(null);
  const gridRef = useRef<HTMLDivElement>(null);
  // Serialized save queue + per-row optimistic pending values so rapid keyboard
  // navigation (Tab / Enter / Arrows) never drops edits or clobbers sibling cells.
  const saveQueueRef = useRef<Promise<void>>(Promise.resolve());
  const pendingSaveCountRef = useRef(0);
  const pendingEditsRef = useRef<Map<string, Record<string, unknown>>>(new Map());
  const editSessionRef = useRef(0);
  const handledSessionRef = useRef(-1);

  // New row being added (inline at bottom)
  const [addingRow, setAddingRow] = useState(false);
  const [newRowData, setNewRowData] = useState<Record<string, string>>({});

  // Delete state
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
  const [rowToDelete, setRowToDelete] = useState<string | null>(null);

  // Paste dialog
  const [pasteDialogOpen, setPasteDialogOpen] = useState(false);
  const [pasteText, setPasteText] = useState('');
  const [parsedPasteRows, setParsedPasteRows] = useState<Record<string, unknown>[]>([]);

  // Reset per-table local view state when navigating directly between lookup tables
  const prevTableNameRef = useRef(name);
  useEffect(() => {
    if (prevTableNameRef.current === name) return;
    prevTableNameRef.current = name;
    setShowInspector(false);
    setIngestionOpen(false);
    setIngestionForm(null);
    setIngestionDirty(false);
    setIngestionHeaderEdited(false);
    setCronDescription('');
    setCronError('');
    setDeleteIngestionDialog(false);
    setDeleteTableDialog(false);
    setPage(1);
    setSearchValue('');
    setSearchResult(null);
    setSearched(false);
    setNotFound(false);
    setActiveCell(null);
    setEditValue('');
    setAddingRow(false);
    setNewRowData({});
    setDeleteDialogOpen(false);
    setRowToDelete(null);
    setPasteDialogOpen(false);
    setPasteText('');
    setParsedPasteRows([]);
  }, [name]);

  // Search handlers
  const handleSearch = async () => {
    if (!table || !searchValue.trim()) return;

    const keyField = table.primary_key || table.columns[0]?.name;
    if (!keyField) {
      toast({ title: 'Cannot search', description: 'No columns available to search', variant: 'destructive' });
      return;
    }

    try {
      setSearched(true);
      setNotFound(false);
      const result = await queryLookup({
        table_name: table.name,
        key_field: keyField,
        key_value: searchValue.trim(),
      });

      if ('found' in result && result.found && result.fields) {
        setSearchResult(result.fields);
        setNotFound(false);
      } else {
        setSearchResult(null);
        setNotFound(true);
      }
    } catch (err) {
      toast({ title: 'Search failed', description: err instanceof Error ? err.message : 'Unknown error', variant: 'destructive' });
      setSearchResult(null);
      setNotFound(true);
    }
  };

  const clearSearch = () => {
    setSearchValue('');
    setSearchResult(null);
    setSearched(false);
    setNotFound(false);
  };

  // Focus cell input when active cell changes
  useEffect(() => {
    if (activeCell && cellInputRef.current) {
      cellInputRef.current.focus();
      cellInputRef.current.select();
    }
  }, [activeCell]);

  // Keep a ref to the latest fetched rows so serialized keyboard saves never
  // compare against a stale render closure during rapid Tab/Enter navigation.
  const rowsRef = useRef<Record<string, unknown>[]>([]);

  // Inline edit handlers
  const getCellDisplayValue = (row: Record<string, unknown>, col: string): unknown => {
    const rowId = lookupRowId(row);
    const pending = pendingEditsRef.current.get(rowId);
    if (pending && col in pending) return pending[col];
    return row[col];
  };

  const startEdit = (rowIdx: number, col: string, currentValue: unknown) => {
    if (!canEdit) return;
    editSessionRef.current += 1;
    const row = rowsRef.current[rowIdx];
    const effectiveValue = row ? getCellDisplayValue(row, col) : currentValue;
    setEditValue(effectiveValue === null || effectiveValue === undefined ? '' : String(effectiveValue));
    setActiveCell({ rowIdx, col });
  };

  const enqueueCellSave = (
    targetCell: { rowIdx: number; col: string },
    rawValue: string,
    clearActive: boolean,
  ) => {
    if (!canEdit || !table || !name) return;

    const currentRow = rowsRef.current[targetCell.rowIdx];
    if (!currentRow) return;
    const rowId = lookupRowId(currentRow);
    const targetColMeta = table.columns.find((c) => c.name === targetCell.col);
    if (!targetColMeta) return;

    const parsedNext = parseValueForType(rawValue, targetColMeta.data_type);
    const prevValue = getCellDisplayValue(currentRow, targetCell.col);
    if (clearActive) {
      setActiveCell(null);
    }
    // Skip no-op saves when the cell value did not change.
    if (Object.is(parsedNext, prevValue)) {
      return;
    }

    const rowPending = {
      ...(pendingEditsRef.current.get(rowId) ?? {}),
      [targetCell.col]: parsedNext,
    };
    pendingEditsRef.current.set(rowId, rowPending);

    const fields: Record<string, unknown> = {};
    table.columns.forEach((col) => {
      if (col.name in rowPending) {
        fields[col.name] = rowPending[col.name];
      } else {
        fields[col.name] = currentRow[col.name];
      }
    });

    pendingSaveCountRef.current += 1;
    const tableName = name;
    saveQueueRef.current = saveQueueRef.current
      .then(async () => {
        try {
          await updateRow({ name: tableName, rowId, fields });
        } catch (err) {
          toast({
            title: 'Failed to update',
            description: err instanceof Error ? err.message : 'Unknown error',
            variant: 'destructive',
          });
        } finally {
          pendingSaveCountRef.current -= 1;
          if (pendingSaveCountRef.current === 0) {
            pendingEditsRef.current.clear();
            refetchRows();
          }
        }
      });
  };

  const saveEdit = (sessionId?: number) => {
    const sid = sessionId ?? editSessionRef.current;
    if (handledSessionRef.current === sid) return;
    handledSessionRef.current = sid;
    if (!activeCell) return;
    enqueueCellSave(activeCell, editValue, true);
  };

  // Cell keyboard navigation
  const handleCellKeyDown = (e: React.KeyboardEvent<HTMLInputElement>, rowIdx: number, colName: string) => {
    const input = e.currentTarget;
    const atStart = input.selectionStart === 0 && input.selectionEnd === 0;
    const atEnd = input.selectionStart === input.value.length && input.selectionEnd === input.value.length;
    const colIdx = displayColumns.findIndex((c) => c.name === colName);

    const commitAndMove = (nextRowIdx: number, nextCol: string) => {
      handledSessionRef.current = editSessionRef.current;
      enqueueCellSave({ rowIdx, col: colName }, editValue, false);
      const row = rows[nextRowIdx];
      if (row) {
        startEdit(nextRowIdx, nextCol, row[nextCol]);
      } else {
        setActiveCell(null);
      }
    };

    if (e.key === 'Tab') {
      e.preventDefault();
      const nextColIdx = e.shiftKey ? colIdx - 1 : colIdx + 1;
      if (nextColIdx >= 0 && nextColIdx < displayColumns.length) {
        commitAndMove(rowIdx, displayColumns[nextColIdx].name);
      } else if (!e.shiftKey && nextColIdx >= displayColumns.length && rowIdx + 1 < rows.length) {
        commitAndMove(rowIdx + 1, displayColumns[0].name);
      } else {
        handledSessionRef.current = editSessionRef.current;
        enqueueCellSave({ rowIdx, col: colName }, editValue, true);
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (rowIdx + 1 < rows.length) {
        commitAndMove(rowIdx + 1, colName);
      } else {
        handledSessionRef.current = editSessionRef.current;
        enqueueCellSave({ rowIdx, col: colName }, editValue, true);
      }
    } else if (e.key === 'Escape') {
      handledSessionRef.current = editSessionRef.current;
      setActiveCell(null);
      input.blur();
    } else if (e.key === 'ArrowUp' && rowIdx > 0) {
      e.preventDefault();
      commitAndMove(rowIdx - 1, colName);
    } else if (e.key === 'ArrowDown' && rowIdx + 1 < rows.length) {
      e.preventDefault();
      commitAndMove(rowIdx + 1, colName);
    } else if (e.key === 'ArrowLeft' && atStart && colIdx > 0) {
      e.preventDefault();
      commitAndMove(rowIdx, displayColumns[colIdx - 1].name);
    } else if (e.key === 'ArrowRight' && atEnd && colIdx < displayColumns.length - 1) {
      e.preventDefault();
      commitAndMove(rowIdx, displayColumns[colIdx + 1].name);
    }
  };

  // Paste in grid
  const handleGridPaste = useCallback((e: React.ClipboardEvent) => {
    if (!canEdit || !activeCell || !table || !name) return;

    const text = e.clipboardData.getData('text/plain');
    if (!text) return;

    const pastedLines = text.split('\n').filter((l) => l.length > 0);
    // If more than one line or tabs, open paste dialog instead
    if (pastedLines.length > 1 || pastedLines[0]?.includes('\t')) {
      e.preventDefault();
      setPasteText(text);
      setPasteDialogOpen(true);
      return;
    }
    // Single value paste — let the browser handle it into the input
  }, [canEdit, activeCell, table, name]);

  // Add row handlers
  const startAddRow = () => {
    if (!table) return;
    const emptyRow: Record<string, string> = {};
    table.columns.forEach((col) => { emptyRow[col.name] = ''; });
    setNewRowData(emptyRow);
    setAddingRow(true);
  };

  const cancelAddRow = () => {
    setAddingRow(false);
    setNewRowData({});
  };

  const saveNewRow = async () => {
    if (!table || !name) return;

    const record: Record<string, unknown> = {};
    table.columns.forEach((col) => {
      const val = newRowData[col.name];
      record[col.name] = parseValueForType(val, col.data_type);
    });

    try {
      await addRows({ name, rows: [record] });
      toast({ title: 'Row added' });
      setAddingRow(false);
      setNewRowData({});
      refetchRows();
      refetchTable();
    } catch (err) {
      toast({ title: 'Failed to add row', description: err instanceof Error ? err.message : 'Unknown error', variant: 'destructive' });
    }
  };

  // New row keyboard navigation
  const handleNewRowKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      saveNewRow();
    } else if (e.key === 'Escape') {
      cancelAddRow();
    } else if (e.key === 'Tab') {
      // Let browser handle tab between inputs in the new row
    }
  };

  // Delete handlers
  const confirmDelete = (rowId: string) => {
    setRowToDelete(rowId);
    setDeleteDialogOpen(true);
  };

  const handleDelete = async () => {
    if (rowToDelete === null || !name) return;

    try {
      await deleteRowMutate({ name, rowId: rowToDelete });
      toast({ title: 'Row deleted' });
      setDeleteDialogOpen(false);
      setRowToDelete(null);
      refetchRows();
      refetchTable();
    } catch (err) {
      toast({ title: 'Failed to delete', description: err instanceof Error ? err.message : 'Unknown error', variant: 'destructive' });
    }
  };

  // Paste dialog handlers
  const parsePasteText = useCallback((text: string) => {
    if (!table || !text.trim()) {
      setParsedPasteRows([]);
      return;
    }

    const lines = text.trim().split('\n').filter((l) => l.trim());
    if (lines.length === 0) {
      setParsedPasteRows([]);
      return;
    }

    const columns = table.columns;

    const firstLineParts = lines[0].split('\t');
    const hasHeader = columns.length > 1 && firstLineParts.length === columns.length &&
      firstLineParts.some((p) => columns.some((c) => c.name.toLowerCase() === p.trim().toLowerCase()));

    const dataLines = hasHeader ? lines.slice(1) : lines;

    if (columns.length === 1) {
      const pastedRows = dataLines.map((line) => ({
        [columns[0].name]: parseValueForType(line.trim(), columns[0].data_type),
      }));
      setParsedPasteRows(pastedRows);
    } else {
      const pastedRows = dataLines.map((line) => {
        const parts = line.split('\t');
        const row: Record<string, unknown> = {};
        columns.forEach((col, i) => {
          row[col.name] = i < parts.length ? parseValueForType(parts[i].trim(), col.data_type) : null;
        });
        return row;
      });
      setParsedPasteRows(pastedRows);
    }
  }, [table]);

  useEffect(() => {
    parsePasteText(pasteText);
  }, [pasteText, parsePasteText]);

  const handlePasteSubmit = async () => {
    if (!name || parsedPasteRows.length === 0) return;

    try {
      const result = await addRows({ name, rows: parsedPasteRows });
      toast({ title: 'Rows added', description: `Added ${result.inserted} rows` });
      setPasteDialogOpen(false);
      setPasteText('');
      setParsedPasteRows([]);
      refetchRows();
      refetchTable();
    } catch (err) {
      toast({ title: 'Failed to add rows', description: err instanceof Error ? err.message : 'Unknown error', variant: 'destructive' });
    }
  };

  if (tableLoading || (rowsLoading && !rowsPage)) {
    return (
      <div className="px-6 pt-5 pb-6">
        <div className="flex items-center justify-center py-12">
          <LoadingIcon variant="stripes" className="w-8 h-8 text-primary" />
        </div>
      </div>
    );
  }

  if (!table) {
    return (
      <div className="px-6 pt-5 pb-6">
        <div className="py-12 text-center">
          <p className="text-[12px] text-muted-foreground">Lookup table not found</p>
        </div>
      </div>
    );
  }

  const keyField = table.primary_key || table.columns[0]?.name;
  const displayColumns = table.columns;
  const rows = rowsPage?.rows || [];
  rowsRef.current = rows;
  const totalPages = rowsPage?.total_pages || 1;
  const total = rowsPage?.total ?? table.row_count;
  const pageOffset = (page - 1) * PAGE_SIZE;
  // Backend exposes scheduled URL ingestion jobs, but does not record whether
  // non-ingested tables were uploaded from a file or defined manually.
  const source: LookupSource | null = ingestion ? 'url' : null;

  return (
    <div className="flex w-full flex-col px-6 pt-5 pb-6">
      {/* Header — global TopBar (AppBreadcrumbs) renders the breadcrumb */}
      <PageHeader
        title={<span className="font-mono">{table.name}</span>}
        badge={
          table.primary_key ? (
            <span className="font-mono text-[11.5px] text-muted-foreground">
              pk: {table.primary_key}
            </span>
          ) : undefined
        }
        description={table.description || undefined}
        meta={
          <MetaRow
            items={[
              <span key="rows" className="tabular-nums">
                <span className="text-foreground/80">{total.toLocaleString()}</span>{' '}
                row{total === 1 ? '' : 's'}
              </span>,
              <span key="cols" className="tabular-nums">
                <span className="text-foreground/80">{displayColumns.length}</span>{' '}
                column{displayColumns.length === 1 ? '' : 's'}
              </span>,
              source ? <SourceTag key="source" source={source} /> : null,
              <span key="updated">
                Updated <span className="font-mono">{formatUTC(table.updated_at)}</span>
              </span>,
            ]}
          />
        }
        actions={
          <>
            {canReplace && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => navigate(`/rules/lookup-tables/new?update=${encodeURIComponent(table.name)}`)}
              >
                <RefreshCw className="w-3.5 h-3.5" strokeWidth={1.5} />
                Replace data
              </Button>
            )}
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setShowInspector((s) => !s)}
              aria-pressed={showInspector}
              data-testid="lookup-details-toggle"
              className={cn(showInspector && 'bg-muted text-foreground')}
            >
              <PanelRight className="w-3.5 h-3.5" strokeWidth={1.5} />
              Details
            </Button>
          </>
        }
      />

      <MasterDetailLayout
        className="mt-4"
        selectedId={showInspector ? table.id : null}
        onCloseInspector={() => setShowInspector(false)}
        keyboardEnabled={
          showInspector &&
          !deleteTableDialog &&
          !deleteDialogOpen &&
          !deleteIngestionDialog &&
          !pasteDialogOpen &&
          !activeCell &&
          !addingRow
        }
        inspector={
          showInspector ? (
            <LookupTableDetailInspectorCard
              table={table}
              totalRows={total}
              ingestion={ingestion}
              source={source}
              usage={canViewDetections ? usage : undefined}
              canViewDetections={canViewDetections}
              canEdit={canEdit}
              canDelete={canDelete}
              triggering={triggering}
              onTrigger={handleTriggerIngestion}
              onDelete={() => setDeleteTableDialog(true)}
              onClose={() => setShowInspector(false)}
            />
          ) : null
        }
      >
        <div className="space-y-4">
          {/* Ingestion Section */}
          {!ingestionLoading && (
            <Collapsible open={ingestionOpen} onOpenChange={setIngestionOpen}>
              <div className="border-y border-border">
                <CollapsibleTrigger asChild>
                  <button type="button" className="w-full flex items-center justify-between py-2.5 hover:bg-card/50 transition-colors">
                    <div className="flex items-center gap-2.5">
                      <Download className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
                      <span className="text-[12.5px] font-semibold text-foreground">Automated ingestion</span>
                      {ingestion && (
                        <div className="flex items-center gap-1.5">
                          {getStatusIcon(ingestion.last_run_status)}
                          <StatusText tone={ingestion.enabled ? 'success' : 'neutral'} dot={false} className="text-[11px]">
                            {ingestion.enabled ? 'Enabled' : 'Disabled'}
                          </StatusText>
                          {ingestion.connection_id && (
                            <span className="ml-1.5 text-[11px] text-muted-foreground">Vault connection</span>
                          )}
                        </div>
                      )}
                      {!ingestion && !ingestionForm && (
                        <span className="text-[11px] text-muted-foreground">Not configured</span>
                      )}
                    </div>
                    <ChevronDown className={`w-3.5 h-3.5 text-muted-foreground transition-transform ${ingestionOpen ? 'rotate-180' : ''}`} strokeWidth={1.5} />
                  </button>
                </CollapsibleTrigger>
                <CollapsibleContent>
                  <div className="pb-4 pt-1">
                    {!ingestion && !ingestionForm ? (
                      <div className="flex flex-wrap items-center gap-3">
                        <p className="text-[12px] text-muted-foreground">
                          Keep this table in sync with a remote URL.
                        </p>
                        {canEdit && (
                          <Button type="button" variant="outline" size="sm" onClick={startNewIngestion}>
                            Configure ingestion
                          </Button>
                        )}
                      </div>
                    ) : (
                      <div className="space-y-3">
                        {/* Status row (only when saved) */}
                        {ingestion && (
                          <div className="grid gap-3 md:grid-cols-3 pb-3 border-b border-border/50">
                            <div>
                              <SectionLabel as="div" className="mb-1">Last run</SectionLabel>
                              <RunStatus status={ingestion.last_run_status} />
                              {ingestion.last_run_at && (
                                <p className="text-[11px] font-mono text-muted-foreground mt-1">{formatUTC(ingestion.last_run_at)}</p>
                              )}
                            </div>
                            <div>
                              <SectionLabel as="div" className="mb-1">Next run</SectionLabel>
                              {ingestion.next_run_at ? (
                                <p className="text-[11px] font-mono text-foreground/80">{formatUTC(ingestion.next_run_at)}</p>
                              ) : (
                                <p className="text-[11px] text-muted-foreground">Not scheduled</p>
                              )}
                            </div>
                            {canEdit && (
                              <div className="flex items-end gap-1.5 justify-end">
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  onClick={handleTriggerIngestion}
                                  disabled={triggering}
                                  className="h-7 px-2 text-[11px]"
                                >
                                  {triggering ? <LoadingIcon variant="stripes" className="w-3 h-3" strokeWidth={1.5} /> : <Play className="w-3 h-3" strokeWidth={1.5} />}
                                  Run now
                                </Button>
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  onClick={handleToggleIngestion}
                                  className="h-7 px-2 text-[11px]"
                                >
                                  {ingestion.enabled ? 'Disable' : 'Enable'}
                                </Button>
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="icon"
                                  onClick={() => setDeleteIngestionDialog(true)}
                                  className="h-7 w-7 text-destructive hover:bg-destructive/10 hover:text-destructive"
                                  aria-label="Remove ingestion"
                                >
                                  <Trash2 className="w-3 h-3" strokeWidth={1.5} />
                                </Button>
                              </div>
                            )}
                          </div>
                        )}
                        {ingestion?.last_run_error && (
                          <div className="flex items-start gap-2 p-2.5 bg-destructive/5 rounded-md border border-destructive/20">
                            <CircleAlert className="w-3.5 h-3.5 text-destructive mt-0.5 shrink-0" strokeWidth={1.5} />
                            <p className="text-[11px] font-mono text-destructive">{ingestion.last_run_error}</p>
                          </div>
                        )}

                        {/* Form */}
                        {ingestionForm && (
                          <fieldset disabled={!canEdit} className="space-y-3 disabled:opacity-80">
                            <div className="space-y-1.5">
                              <Label className="text-[11px] font-medium text-muted-foreground">Source URL</Label>
                              <div className="flex items-center gap-2">
                                <Globe className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} />
                                <Input
                                  value={ingestionForm.url}
                                  onChange={(e) => {
                                    updateIngestionField('url', e.target.value);
                                    if (!ingestionHeaderEdited) updateIngestionField('hasHeader', urlFirstRowIsHeader(e.target.value));
                                  }}
                                  placeholder="https://example.com/data.csv"
                                  className="border-border rounded-md h-8 text-[12px] font-mono"
                                />
                              </div>
                            </div>

                            {/* Read-only API-bound vault connection notice + explicit detach guard */}
                            {hasStoredVaultConnection && (
                              <div className="space-y-1.5">
                                <div
                                  data-testid="vault-connection-notice"
                                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-muted/40 px-2.5 py-2 text-[11.5px] text-muted-foreground"
                                >
                                  <span className="min-w-0">
                                    {isDetachingVaultConnection ? (
                                      'Vault connection will be detached when you save. Subsequent fetches will run unauthenticated.'
                                    ) : (
                                      <>
                                        An API-bound vault connection is attached to{' '}
                                        <span className="font-mono text-foreground/90">
                                          {savedIngestionOrigin ?? ingestion?.url}
                                        </span>
                                        .
                                      </>
                                    )}
                                  </span>
                                  {canEdit && (
                                    <Button
                                      type="button"
                                      variant="outline"
                                      size="sm"
                                      data-testid="detach-vault-connection-btn"
                                      onClick={() =>
                                        updateIngestionField('detach_connection', !isDetachingVaultConnection)
                                      }
                                      className={cn(
                                        'h-7 shrink-0 px-2 text-[11px]',
                                        !isDetachingVaultConnection &&
                                          'text-destructive hover:bg-destructive/10 hover:text-destructive',
                                      )}
                                    >
                                      {isDetachingVaultConnection ? 'Keep connection' : 'Detach vault connection'}
                                    </Button>
                                  )}
                                </div>
                                {vaultOriginMismatch && (
                                  <p
                                    role="alert"
                                    data-testid="vault-origin-mismatch-error"
                                    className="text-[11px] text-destructive"
                                  >
                                    Changing the host on a vault-authenticated feed requires detaching the vault connection first.
                                  </p>
                                )}
                              </div>
                            )}

                            {/* Pre-existing legacy inline auth headers (read-only redacted key guard) */}
                            {ingestionForm.auth_headers.length > 0 && (
                              <div className="space-y-1.5 border-t border-border/60 pt-3" data-testid="lookup-inline-auth-headers">
                                <SectionLabel as="div">
                                  Inline auth headers (legacy)
                                </SectionLabel>
                                {ingestionForm.auth_headers.map((row, idx) => {
                                  const isRedacted = row.value === '***REDACTED***';
                                  return (
                                    <div key={idx} className="flex items-center gap-1.5">
                                      <Input
                                        value={row.key}
                                        readOnly={isRedacted}
                                        title={
                                          isRedacted
                                            ? 'Header name is read-only while value is redacted; enter a new value or remove this row to rename.'
                                            : undefined
                                        }
                                        onChange={(e) => {
                                          if (isRedacted) return;
                                          const next = ingestionForm.auth_headers.map((item, i) =>
                                            i === idx ? { ...item, key: e.target.value } : item,
                                          );
                                          updateInlineAuthHeaders(next);
                                        }}
                                        placeholder="Header name (e.g. Authorization)"
                                        aria-label={`Auth header name ${idx + 1}`}
                                        className={`h-8 text-[12px] font-mono border-border rounded-md${isRedacted ? ' bg-muted/40 text-muted-foreground cursor-not-allowed' : ''}`}
                                      />
                                      <Input
                                        type={isRedacted ? 'text' : 'password'}
                                        value={row.value}
                                        onChange={(e) => {
                                          const next = ingestionForm.auth_headers.map((item, i) =>
                                            i === idx ? { ...item, value: e.target.value } : item,
                                          );
                                          updateInlineAuthHeaders(next);
                                        }}
                                        placeholder="Header value"
                                        aria-label={`Auth header value ${idx + 1}`}
                                        className="h-8 text-[12px] font-mono border-border rounded-md"
                                      />
                                      {canEdit && (
                                        <Button
                                          type="button"
                                          variant="outline"
                                          size="icon"
                                          onClick={() => updateInlineAuthHeaders(ingestionForm.auth_headers.filter((_, i) => i !== idx))}
                                          className="h-8 w-8 shrink-0 text-muted-foreground hover:text-destructive"
                                          aria-label={`Remove header ${row.key || idx + 1}`}
                                        >
                                          <X className="w-3 h-3" strokeWidth={1.5} />
                                        </Button>
                                      )}
                                    </div>
                                  );
                                })}
                              </div>
                            )}

                            <div className="space-y-1.5 border-t border-border/60 pt-3">
                              <Label className="text-[11px] font-medium text-muted-foreground">Schedule</Label>
                              <div className="flex gap-2">
                                <Input
                                  value={ingestionForm.cron_expression}
                                  onChange={(e) => handleCronChange(e.target.value)}
                                  placeholder="0 0 * * *"
                                  className="border-border rounded-md font-mono h-8 text-[12px]"
                                />
                                <Select onValueChange={handleCronChange}>
                                  <SelectTrigger className="w-[140px] border-border rounded-md h-8 text-[12px]">
                                    <SelectValue placeholder="Presets" />
                                  </SelectTrigger>
                                  <SelectContent className="rounded-md">
                                    {CRON_PRESETS.map((preset) => (
                                      <SelectItem key={preset.value} value={preset.value} className="text-foreground">
                                        {preset.label}
                                      </SelectItem>
                                    ))}
                                  </SelectContent>
                                </Select>
                              </div>
                              {cronDescription && <p className="text-[11px] text-success">{cronDescription}</p>}
                              {cronError && <p className="text-[11px] text-destructive">{cronError}</p>}
                            </div>

                            <div className="grid grid-cols-2 gap-3">
                              <div className="space-y-1.5">
                                <Label className="text-[11px] font-medium text-muted-foreground">Format</Label>
                                <Select value={ingestionForm.format} onValueChange={(v) => updateIngestionField('format', v as FileFormat)}>
                                  <SelectTrigger className="border-border rounded-md h-8 text-[12px]">
                                    <SelectValue />
                                  </SelectTrigger>
                                  <SelectContent className="rounded-md">
                                    <SelectItem value="csv" className="text-foreground">CSV</SelectItem>
                                    <SelectItem value="json" className="text-foreground">JSON</SelectItem>
                                    <SelectItem value="ndjson" className="text-foreground">NDJSON</SelectItem>
                                  </SelectContent>
                                </Select>
                              </div>
                              <div className="space-y-1.5">
                                <Label className="text-[11px] font-medium text-muted-foreground">Mode</Label>
                                <Select value={ingestionForm.mode} onValueChange={(v) => updateIngestionField('mode', v as 'replace' | 'append')}>
                                  <SelectTrigger className="border-border rounded-md h-8 text-[12px]">
                                    <SelectValue />
                                  </SelectTrigger>
                                  <SelectContent className="rounded-md">
                                    <SelectItem value="replace" className="text-foreground">Replace</SelectItem>
                                    <SelectItem value="append" className="text-foreground">Append</SelectItem>
                                  </SelectContent>
                                </Select>
                              </div>
                            </div>

                            <div className="flex items-center gap-3">
                              <Label className="w-[140px] text-[12px] text-foreground/80">First row is header</Label>
                              <Switch checked={ingestionForm.hasHeader} onCheckedChange={(v) => { updateIngestionField('hasHeader', v); setIngestionHeaderEdited(true); }} />
                            </div>

                            <div className="flex items-center gap-3">
                              <Label className="w-[140px] text-[12px] text-foreground/80">Enabled</Label>
                              <Switch
                                checked={ingestionForm.enabled}
                                onCheckedChange={(v) => updateIngestionField('enabled', v)}
                              />
                            </div>

                            {canEdit && ingestionDirty && (
                              <div className="flex gap-2 pt-1">
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="sm"
                                  onClick={() => {
                                    if (ingestion) {
                                      setIngestionHeaderEdited(ingestion.parser_config.has_header != null);
                                      setIngestionForm({
                                        url: ingestion.url,
                                        cron_expression: ingestion.cron_expression,
                                        format: ingestion.parser_config.format,
                                        hasHeader: ingestion.parser_config.has_header ?? ingestion.parser_config.csv_has_headers ?? true,
                                        mode: ingestion.destination.mode || 'replace',
                                        enabled: ingestion.enabled,
                                        detach_connection: false,
                                        auth_headers: Object.entries(ingestion.auth_headers ?? {}).map(([key, value]) => ({ key, value })),
                                        auth_headers_modified: false,
                                      });
                                    } else {
                                      setIngestionHeaderEdited(false);
                                      setIngestionForm(null);
                                    }
                                    setIngestionDirty(false);
                                    setCronDescription('');
                                    setCronError('');
                                  }}
                                >
                                  {ingestion ? 'Discard changes' : 'Cancel'}
                                </Button>
                                <Button
                                  type="button"
                                  size="sm"
                                  onClick={handleSaveIngestion}
                                  disabled={
                                    savingIngestion ||
                                    !ingestionForm.url ||
                                    !ingestionForm.cron_expression ||
                                    vaultOriginMismatch
                                  }
                                >
                                  {savingIngestion ? <LoadingIcon variant="stripes" className="w-3.5 h-3.5" strokeWidth={1.5} /> : <Save className="w-3.5 h-3.5" strokeWidth={1.5} />}
                                  Save
                                </Button>
                              </div>
                            )}
                          </fieldset>
                        )}
                      </div>
                    )}
                  </div>
                </CollapsibleContent>
              </div>
            </Collapsible>
          )}

          {/* Search bar — lookup by primary key */}
          <div className="flex flex-wrap items-center gap-2">
            <InputGroup icon={Search} size="sm" className="flex-1 min-w-[200px] max-w-md">
              <Input
                type="search"
                placeholder={`Look up by ${keyField || 'value'}…`}
                value={searchValue}
                onChange={(e) => setSearchValue(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
                className="h-8 font-mono text-[12px]"
              />
            </InputGroup>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleSearch}
              disabled={queryLoading || !searchValue.trim()}
            >
              {queryLoading ? <LoadingIcon variant="stripes" className="w-3.5 h-3.5" strokeWidth={1.5} /> : 'Search'}
            </Button>
            {searched && (
              <Button type="button" variant="outline" size="sm" onClick={clearSearch}>
                Clear
              </Button>
            )}
            <span className="flex-1" />
            {canEdit && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setPasteDialogOpen(true)}
              >
                <ClipboardPaste className="w-3.5 h-3.5" strokeWidth={1.5} />
                Paste
              </Button>
            )}
          </div>

      {/* Search Result */}
      {searched && (
        <div>
          {notFound ? (
            <div className="flex items-center gap-2 text-muted-foreground py-2 text-[11.5px]">
              <CircleAlert className="w-3.5 h-3.5" strokeWidth={1.5} />
              <span>No match found for <span className="font-mono text-foreground/80">&quot;{searchValue}&quot;</span></span>
            </div>
          ) : searchResult ? (
            <div className="border-y border-border">
              <Table>
                <TableHeader>
                  <TableRow className="border-border hover:bg-transparent">
                    <TableHead className="text-muted-foreground text-[11.5px] font-medium w-1/3 h-8">Field</TableHead>
                    <TableHead className="text-muted-foreground text-[11.5px] font-medium h-8">Value</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {Object.entries(searchResult).map(([key, value]) => (
                    <TableRow key={key} className="border-border hover:bg-foreground/[0.02]">
                      <TableCell className="font-mono text-[12px] text-foreground py-1.5">{key}</TableCell>
                      <TableCell className="text-foreground py-1.5">
                        <CellDisplay value={value} />
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          ) : null}
        </div>
      )}

      {/* Spreadsheet Grid */}
      <div
        ref={gridRef}
        className="rounded-md border border-border overflow-x-auto bg-card"
        onPaste={handleGridPaste}
      >
        <table className="w-full border-collapse font-mono text-[11px]">
          <thead>
            <tr className="border-b border-border">
              {/* Row number header */}
              <th className="w-10 min-w-[40px] h-[28px] px-2 py-0 bg-foreground/[0.02] border-r border-border text-center text-[11px] text-muted-foreground font-normal select-none" />
              {displayColumns.map((col) => (
                <th
                  key={col.name}
                  className="min-w-[140px] h-[28px] border-r border-border bg-foreground/[0.02] px-2.5 py-1.5 text-left select-none"
                >
                  <div className="flex items-center gap-1.5">
                    <span className="text-[11px] font-medium text-foreground truncate">
                      {col.name}
                    </span>
                    {col.name === table.primary_key && (
                      <Key className="w-3 h-3 text-warning shrink-0" strokeWidth={1.5} />
                    )}
                    <span className="text-[11px] font-normal text-muted-foreground/70 ml-auto shrink-0">
                      {col.data_type}
                    </span>
                  </div>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row, rowIdx) => {
              const rowId = lookupRowId(row);
              const rowNum = pageOffset + rowIdx + 1;
              return (
                <tr key={rowId} className="border-b border-border/40 group/row hover:bg-foreground/[0.02]">
                  {/* Row number / delete */}
                  <td className="w-10 min-w-[40px] h-[24px] px-2 py-0 bg-foreground/[0.02] border-r border-border/50 text-center text-[11px] text-muted-foreground select-none relative tabular-nums">
                    {canEdit ? (
                      <>
                        <span className="group-hover/row:hidden group-focus-within/row:hidden">{rowNum}</span>
                        <button
                          onClick={() => confirmDelete(rowId)}
                          className="hidden group-hover/row:flex group-focus-within/row:flex items-center justify-center w-full text-muted-foreground hover:text-destructive transition-colors"
                          title="Delete row"
                          aria-label={`Delete row ${rowNum}`}
                        >
                          <X className="w-3 h-3" strokeWidth={1.5} />
                        </button>
                      </>
                    ) : (
                      <span>{rowNum}</span>
                    )}
                  </td>
                  {displayColumns.map((col) => {
                    const isActive = canEdit && activeCell?.rowIdx === rowIdx && activeCell?.col === col.name;
                    const displayVal = getCellDisplayValue(row, col.name);
                    return (
                      <td
                        key={col.name}
                        data-testid={`lookup-cell-${rowIdx}-${col.name}`}
                        className={`border-r border-border/40 p-0 ${
                          isActive ? 'ring-2 ring-primary ring-inset bg-primary/5' : ''
                        }`}
                        onClick={() => {
                          if (canEdit && !isActive) startEdit(rowIdx, col.name, displayVal);
                        }}
                      >
                        {isActive ? (
                          <input
                            ref={cellInputRef}
                            type="text"
                            value={editValue}
                            onChange={(e) => setEditValue(e.target.value)}
                            onKeyDown={(e) => handleCellKeyDown(e, rowIdx, col.name)}
                            onBlur={() => saveEdit(editSessionRef.current)}
                            className="w-full h-[24px] px-2.5 bg-transparent text-foreground font-mono text-[11px] outline-none"
                          />
                        ) : (
                          <div className={`px-2.5 py-[5px] h-[24px] truncate ${canEdit ? 'cursor-cell' : ''}`}>
                            <CellDisplay value={displayVal} />
                          </div>
                        )}
                      </td>
                    );
                  })}
                </tr>
              );
            })}

            {/* New row being added */}
            {canEdit && addingRow && (
              <tr className="border-b border-border/40 bg-primary/5">
                <td className="w-10 min-w-[40px] h-[24px] px-2 py-0 bg-foreground/[0.02] border-r border-border/50 text-center">
                  <button
                    onClick={cancelAddRow}
                    className="text-muted-foreground hover:text-destructive transition-colors"
                    title="Cancel"
                  >
                    <X className="w-3 h-3" strokeWidth={1.5} />
                  </button>
                </td>
                {displayColumns.map((col, colIdx) => (
                  <td key={col.name} className="border-r border-border/40 p-0">
                    <input
                      type="text"
                      value={newRowData[col.name] || ''}
                      onChange={(e) => setNewRowData((prev) => ({ ...prev, [col.name]: e.target.value }))}
                      placeholder={col.data_type}
                      aria-label={`New row ${col.name}`}
                      data-testid={`lookup-new-row-${col.name}`}
                      className="w-full h-[24px] px-2.5 bg-transparent text-foreground font-mono text-[11px] outline-none placeholder:text-muted-foreground/40"
                      onKeyDown={handleNewRowKeyDown}
                      autoFocus={colIdx === 0}
                    />
                  </td>
                ))}
              </tr>
            )}

            {/* Add row button */}
            {canEdit && (
              <tr>
                <td className="w-10 min-w-[40px] h-[26px] px-2 py-0 bg-foreground/[0.02] border-r border-border/50">
                  <button
                    onClick={startAddRow}
                    className="w-full h-full flex items-center justify-center text-muted-foreground hover:text-primary transition-colors"
                    title="Add row"
                    aria-label="Add row"
                    data-testid="lookup-add-row"
                    disabled={addingRow}
                  >
                    <Plus className="w-3 h-3" strokeWidth={1.5} />
                  </button>
                </td>
                <td
                  colSpan={displayColumns.length}
                  className="font-sans text-[11px] text-muted-foreground px-2.5 py-1.5 h-[26px] cursor-pointer hover:text-foreground transition-colors"
                  onClick={() => !addingRow && startAddRow()}
                >
                  {addingRow ? 'Type values and press Enter to save' : 'Click to add a row, or paste data (Ctrl+V)'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="flex items-center justify-between">
          <p className="text-[11px] text-muted-foreground">
            Page <span className="font-mono tabular-nums text-foreground/80">{page}</span> of <span className="font-mono tabular-nums text-foreground/80">{totalPages}</span>
          </p>
          <div className="flex items-center gap-1.5">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page <= 1}
            >
              <ChevronLeft className="w-3 h-3" strokeWidth={1.5} />
              Previous
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={page >= totalPages}
            >
              Next
              <ChevronRight className="w-3 h-3" strokeWidth={1.5} />
            </Button>
          </div>
        </div>
      )}
        </div>
      </MasterDetailLayout>

      {/* Delete Ingestion Confirmation */}
      <ConfirmDialog
        open={deleteIngestionDialog}
        onOpenChange={setDeleteIngestionDialog}
        variant="danger"
        title="Remove ingestion"
        description="Remove the automated ingestion config? The table data will not be affected."
        confirmLabel="Remove"
        onConfirm={handleDeleteIngestion}
      />

      {/* Delete Row Confirmation */}
      <ConfirmDialog
        open={deleteDialogOpen}
        onOpenChange={setDeleteDialogOpen}
        variant="danger"
        title="Delete row"
        description="Permanently delete this row? This action cannot be undone."
        confirmLabel="Delete"
        onConfirm={handleDelete}
      />

      {/* Paste Data Dialog */}
      <DetailSheet
        open={pasteDialogOpen}
        onOpenChange={setPasteDialogOpen}
        size="md"
        title="Paste data"
        description={table.columns.length === 1
          ? 'Paste one value per line.'
          : 'Paste tab-separated values. An optional header row is detected automatically.'}
        footer={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => { setPasteDialogOpen(false); setPasteText(''); setParsedPasteRows([]); }}
            >
              Cancel
            </Button>
            <Button size="sm" onClick={handlePasteSubmit} disabled={parsedPasteRows.length === 0}>
              Add {parsedPasteRows.length} row{parsedPasteRows.length !== 1 ? 's' : ''}
            </Button>
          </>
        }
      >
          <div className="space-y-3">
            <Textarea
              value={pasteText}
              onChange={(e) => setPasteText(e.target.value)}
              placeholder={table.columns.length === 1
                ? `value1\nvalue2\nvalue3`
                : table.columns.map((c) => c.name).join('\t') + '\nvalue1\tvalue2\t...'
              }
              className="min-h-[150px] font-mono text-[12px] border-border rounded-md"
            />

            {parsedPasteRows.length > 0 && (
              <div>
                <div className="flex items-center gap-2 text-[11px] text-muted-foreground mb-1.5">
                  <SectionLabel as="div">Preview</SectionLabel>
                  <span>
                    <span className="font-mono tabular-nums text-foreground/80">{parsedPasteRows.length}</span> row{parsedPasteRows.length !== 1 ? 's' : ''} parsed
                  </span>
                </div>
                <div className="rounded-md border border-border bg-card overflow-x-auto max-h-[200px]">
                  <Table>
                    <TableHeader>
                      <TableRow className="border-border hover:bg-transparent">
                        {displayColumns.map((col) => (
                          <TableHead key={col.name} className="text-muted-foreground font-mono text-[11px] font-medium whitespace-nowrap h-[26px]">
                            {col.name}
                          </TableHead>
                        ))}
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {parsedPasteRows.slice(0, 10).map((row, i) => (
                        <TableRow key={i} className="border-border/40">
                          {displayColumns.map((col) => (
                            <TableCell key={col.name} className="text-foreground py-1 font-mono text-[11px]">
                              <CellDisplay value={row[col.name]} />
                            </TableCell>
                          ))}
                        </TableRow>
                      ))}
                      {parsedPasteRows.length > 10 && (
                        <TableRow className="border-border/40">
                          <TableCell colSpan={displayColumns.length} className="text-center text-muted-foreground text-[11px] py-2">
                            …and {parsedPasteRows.length - 10} more rows
                          </TableCell>
                        </TableRow>
                      )}
                    </TableBody>
                  </Table>
                </div>
              </div>
            )}
          </div>
      </DetailSheet>

      <ConfirmDialog
        open={deleteTableDialog}
        onOpenChange={setDeleteTableDialog}
        variant="danger"
        title="Delete lookup table"
        description={
          <>
            Permanently delete <span className="font-mono">{table.name}</span>? All rows
            and its import settings are removed, and rules that use it will fail until you point them at another table.
          </>
        }
        confirmLabel="Delete"
        onConfirm={handleDeleteTable}
      />
    </div>
  );
}

// --------------------------------------------------------------------
// Adjacent Details InspectorCard (NAN-6249).
// --------------------------------------------------------------------

const SOURCE_LABELS: Record<LookupSource, string> = {
  upload: 'Uploaded file',
  define: 'Manually defined',
  url:    'URL import',
};

interface LookupTableDetailInspectorCardProps {
  table: {
    name: string;
    columns: Array<{ name: string; data_type: string }>;
    size_bytes: number;
    updated_at: string;
    created_by?: { name: string; email: string } | null;
  };
  totalRows: number;
  ingestion: { url: string; parser_config: { format: string }; last_run_status?: string } | null | undefined;
  source: LookupSource | null;
  usage: { rule_id: string; rule_name: string }[] | null | undefined;
  canViewDetections: boolean;
  canEdit: boolean;
  canDelete: boolean;
  triggering: boolean;
  onTrigger: () => void;
  onDelete: () => void;
  onClose: () => void;
}

/**
 * Two-letter initials for an avatar — first letter of the first and last
 * whitespace-separated tokens of the display name. Falls back to the first
 * two letters of the name when there's only one token, and to `-` when no
 * name is available.
 */
function ownerInitials(name: string | undefined): string {
  if (!name) return '-';
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return '-';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  const first = parts[0]?.[0] ?? '';
  const last = parts[parts.length - 1]?.[0] ?? '';
  return `${first}${last}`.toUpperCase();
}

function LookupTableDetailInspectorCard({
  table,
  totalRows,
  ingestion,
  source,
  usage,
  canViewDetections,
  canEdit,
  canDelete,
  triggering,
  onTrigger,
  onDelete,
  onClose,
}: LookupTableDetailInspectorCardProps) {
  const sourceDetail = source === 'url' ? (ingestion?.url ?? '-') : null;
  const format = ingestion?.parser_config?.format ?? '-';
  const updatedUtc = formatUTC(table.updated_at);
  const updatedCompact = formatUTCCompact(table.updated_at);
  const canRefreshNow = canEdit && source === 'url' && Boolean(ingestion);
  const hasFooterActions = canRefreshNow || canDelete;

  return (
    <InspectorCard
      title="Details"
      ariaLabel={`Details for ${table.name}`}
      onClose={onClose}
      closeTestId="lookup-detail-inspector-close"
      data-testid="lookup-detail-inspector-card"
      footer={
        hasFooterActions ? (
          <div className="flex w-full flex-col gap-3">
            {canRefreshNow && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={onTrigger}
                disabled={triggering}
                className="h-8 w-full text-[12px]"
              >
                {triggering ? (
                  <LoadingIcon variant="stripes" className="w-3.5 h-3.5" strokeWidth={1.5} />
                ) : (
                  <RefreshCw className="w-3.5 h-3.5" strokeWidth={1.5} />
                )}
                Refresh now
              </Button>
            )}
            {canDelete && (
              <div className={cn(canRefreshNow && 'border-t border-border/60 pt-3')}>
                <SectionLabel as="div" className="mb-1.5">Danger zone</SectionLabel>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={onDelete}
                  data-testid="lookup-delete-permanently-btn"
                  className="h-8 w-full justify-start border-destructive/30 text-[12px] text-destructive hover:bg-destructive/10 hover:text-destructive"
                >
                  <Trash2 className="w-3.5 h-3.5" strokeWidth={1.5} />
                  Delete permanently
                </Button>
              </div>
            )}
          </div>
        ) : undefined
      }
    >
      <InspectorFactGrid>
        <InspectorField
          label="Source"
          align="start"
          valueTestId="lookup-detail-source"
          value={
            <div className="min-w-0">
              <div>{source ? SOURCE_LABELS[source] : 'Local table'}</div>
              {sourceDetail && (
                <div className="mt-0.5 break-all font-mono text-[11px] text-muted-foreground">
                  {sourceDetail}
                </div>
              )}
            </div>
          }
        />
        <InspectorField
          label="Rows"
          mono
          valueTestId="lookup-detail-rows"
          value={totalRows.toLocaleString()}
        />
        <InspectorField
          label="Columns"
          mono
          valueTestId="lookup-detail-columns"
          value={String(table.columns.length)}
        />
        <InspectorField
          label="Size"
          mono
          valueTestId="lookup-detail-size"
          value={formatBytes(table.size_bytes)}
        />
        <InspectorField
          label="Format"
          mono
          valueTestId="lookup-detail-format"
          value={format}
        />
        <InspectorField
          label="Ownership"
          align="center"
          valueTestId="lookup-detail-ownership"
          value={
            table.created_by ? (
              <span className="inline-flex min-w-0 max-w-full items-center gap-2">
                <span
                  className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-border bg-muted text-[10.5px] font-medium text-muted-foreground"
                  title={table.created_by.email}
                >
                  {ownerInitials(table.created_by.name || table.created_by.email)}
                </span>
                <span className="truncate text-foreground/90" title={table.created_by.email}>
                  {table.created_by.name || table.created_by.email}
                </span>
              </span>
            ) : (
              <span className="text-muted-foreground">-</span>
            )
          }
        />
        <InspectorField
          label="Updated"
          mono
          title={updatedUtc}
          value={updatedCompact}
        />
        <InspectorField
          hidden={!canViewDetections}
          label="Usage"
          tabular
          valueTestId="lookup-detail-usage"
          value={
            usage == null
              ? '-'
              : `${usage.length} rule${usage.length === 1 ? '' : 's'}`
          }
        />
      </InspectorFactGrid>

      {canViewDetections && usage && usage.length > 0 && (
        <div className="mt-3 border-t border-border/60 pt-3">
          <SectionLabel as="div" className="mb-1.5">Referencing rules</SectionLabel>
          <ul className="space-y-1">
            {usage.map((u) => (
              <li key={u.rule_id} className="truncate">
                <Link
                  to={`/rules/${encodeURIComponent(u.rule_id)}`}
                  className="block truncate text-[12px] text-primary hover:underline"
                  title={u.rule_name}
                >
                  {u.rule_name}
                </Link>
              </li>
            ))}
          </ul>
        </div>
      )}
    </InspectorCard>
  );
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function CellDisplay({ value }: { value: unknown }) {
  if (value === null || value === undefined) {
    return <span className="text-muted-foreground/40">-</span>;
  }

  if (typeof value === 'object') {
    return (
      <code className="text-[11px] font-mono bg-foreground/5 px-1 py-[1px] rounded-sm text-primary">
        {JSON.stringify(value)}
      </code>
    );
  }

  if (typeof value === 'boolean') {
    return (
      <span className={value ? 'text-primary' : 'text-muted-foreground'}>
        {value ? 'true' : 'false'}
      </span>
    );
  }

  if (typeof value === 'number') {
    return <span className="text-primary tabular-nums">{value}</span>;
  }

  return <span className="text-foreground/90">{String(value)}</span>;
}
