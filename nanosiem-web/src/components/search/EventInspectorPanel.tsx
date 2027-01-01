// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { useState, useCallback, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { X, Copy, Check, ChevronLeft, ChevronRight, GripVertical, ScanEye, GitBranch, WrapText } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';
import { formatUTCShort } from '@/lib/date-utils';
import { cn, isClickHouseDefault } from '@/lib/utils';
import { copyText } from '@/lib/clipboard';
import { api } from '@/lib/api';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { keyChipSpecs, readKeyChip } from './key-chips';
import {
  flattenEventFields,
  buildFieldCategories,
  isFieldHidden,
  extractDistinctPrimitiveArrayValues,
} from './event-flatten';
import { extractRowEventTimestamp } from '@/lib/time-range';
import { FieldName } from '@/components/ui/field-label';
import { resolveRawView } from './event-raw-text';
import { keywordsForField, type HighlightTerms } from './keyword-highlight';
import { Term } from '@/components/ui/term';
import { Kbd } from '@/components/ui/kbd';
import { IdentityConfidenceGuard } from './IdentityConfidenceGuard';
import { extractRowIdentityGuards } from './identity-confidence';

// ============================================================================
// Types
// ============================================================================

interface SearchResult {
  id: string;
  timestamp: Date;
  hasEventTimestamp?: boolean;
  source: string;
  fields: Record<string, unknown>;
}

interface FieldValueMenuProps {
  fieldName: string;
  value: unknown;
  displayValue: string;
  onAddToQuery: (field: string, value: string, exclude: boolean, eventTimestamp?: Date) => void;
  onSetQuery?: (query: string) => void;
  query?: string;
  highlightKeywords?: string[];
  className?: string;
  notebookActive?: boolean;
  onAddToNotebook?: (entityType: string, value: string) => void;
  eventTimestamp?: Date;
  knownSchemaFields?: ReadonlySet<string>;
  isOcsf?: boolean;
}

export interface EventInspectorPanelProps {
  event: SearchResult;
  fullLogData?: Record<string, unknown>;
  isLoadingFullData?: boolean;
  onClose: () => void;
  onNavigate: (direction: 'prev' | 'next') => void;
  onAddToQuery: (field: string, value: string, exclude: boolean, eventTimestamp?: Date) => void;
  onSetQuery?: (query: string) => void;
  query?: string;
  highlightKeywords?: string[];
  /** NAN-5328: field-scoped terms; when set, a `field=value` term highlights only in its field. */
  highlightTerms?: HighlightTerms;
  notebookActive?: boolean;
  onAddToNotebook?: (entityType: string, value: string) => void;
  hiddenEnrichments?: Set<string>;
  /** Index in results list (for display) */
  eventIndex?: number;
  totalCount?: number;
  /** FieldValueMenu component passed from parent to reuse existing implementation */
  FieldValueMenu: React.ComponentType<FieldValueMenuProps>;
}

// ============================================================================
// Field utilities
//
// The flattening + categorization logic is shared with the inline expanded-row
// view in SearchResults — both live in ./event-flatten so they can't drift.
// ============================================================================

function formatValue(value: unknown): string {
  if (value === null || value === undefined) return '';
  // NAN-1466: Array(String) columns (url.categories, tags, *_tags) arrive as
  // real arrays — render a scalar list as a comma-join, not a JSON blob. Nested
  // arrays/objects (e.g. threat_signals) still fall through to JSON.
  if (Array.isArray(value)) {
    if (value.every((v) => v === null || typeof v !== 'object')) {
      return value.filter((v) => v !== null && v !== undefined).map(String).join(', ');
    }
    return JSON.stringify(value, null, 2);
  }
  if (typeof value === 'object') return JSON.stringify(value, null, 2);
  return String(value);
}

// ============================================================================
// Tabs
// ============================================================================

type InspectorTab = 'fields' | 'raw' | 'json';

// ============================================================================
// Component
// ============================================================================

const MIN_WIDTH = 360;
const MAX_WIDTH = 900;
const DEFAULT_WIDTH = 480;
const STORAGE_KEY = 'nanosiem-inspector-width';

function getStoredWidth(): number {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored) {
      const w = parseInt(stored, 10);
      if (w >= MIN_WIDTH && w <= MAX_WIDTH) return w;
    }
  } catch { /* ignore */ }
  return DEFAULT_WIDTH;
}

export function EventInspectorPanel({
  event,
  fullLogData,
  isLoadingFullData,
  onClose,
  onNavigate,
  onAddToQuery,
  onSetQuery,
  query,
  highlightKeywords = [],
  highlightTerms,
  notebookActive,
  onAddToNotebook,
  hiddenEnrichments = new Set(),
  eventIndex,
  totalCount,
  FieldValueMenu,
}: EventInspectorPanelProps) {
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState<InspectorTab>('fields');
  const [expandedValues, setExpandedValues] = useState<Set<string>>(new Set());
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [wrapRaw, setWrapRaw] = useState(true);
  const [width, setWidth] = useState(getStoredWidth);

  // Active schema profile's field universe (OCSF Phase 7, NAN-1241). Used to
  // categorize fields for the active deployment instead of assuming UDM: under
  // OCSF, promoted fields (`src_endpoint.ip`, `class_uid`, …) are "known" and
  // must land in Core, not the "Extended" (ext spill) bucket. Cached app-wide.
  const { data: schemaFields } = useQuery({
    queryKey: ['schema-fields'],
    queryFn: () => api.getSchemaFields(),
    staleTime: Infinity,
    gcTime: Infinity,
  });
  // Only consult the schema field universe under a NON-UDM profile. Under UDM the
  // backend field universe is a superset of the hand-maintained frontend
  // `UDM_COLUMNS` list (drift is expected — see NAN-1155), so OR-ing it into the
  // Core/Extended decision would silently move some fields from "Extended" to
  // "Core" versus the old `!UDM_COLUMNS.has()` behavior. Gate to non-UDM so UDM
  // categorization stays byte-identical (mirrors AssetView's schemaFieldNames).
  const knownSchemaFields = React.useMemo(
    () =>
      schemaFields && schemaFields.schema !== 'udm'
        ? new Set(schemaFields.fields.map((f) => f.name))
        : new Set<string>(),
    [schemaFields],
  );
  // Per-event key-field summary chips follow the active schema (NAN-1241,
  // NAN-4903): built from the profile-aware field map, shared with SearchResults.
  const schemaMap = useSchemaFieldMap();
  const chipSpecs = React.useMemo(() => keyChipSpecs(schemaMap), [schemaMap]);
  const widthRef = useRef(width);
  widthRef.current = width;
  const isResizing = useRef(false);

  // Merge query fields with full log data
  const displayFields = fullLogData
    ? { ...event.fields, ...fullLogData }
    : event.fields;
  // RC3 P1-1: only pass an event timestamp when the row carries a parseable
  // timestamp (never fabricate "now" for `| fields` projection rows).
  const eventClickTimestamp =
    extractRowEventTimestamp(displayFields) ??
    (event.hasEventTimestamp === true ? event.timestamp : undefined);

  // NAN-1528: OTLP log↔trace correlation. When a log row carries a non-empty
  // trace_id (the column added to logs/ocsf_logs), surface a "View trace" pivot
  // that opens the distributed-trace waterfall.
  const rawTraceId = displayFields?.['trace_id'];
  const traceId =
    typeof rawTraceId === 'string' && rawTraceId.trim() && !isClickHouseDefault(rawTraceId, 'trace_id')
      ? rawTraceId.trim()
      : null;

  const isOcsf = schemaFields?.schema === 'ocsf';
  let flattenedFields = displayFields ? flattenEventFields(displayFields, isOcsf, '', knownSchemaFields) : [];
  if (hiddenEnrichments.size > 0) {
    flattenedFields = flattenedFields.filter(([k]) => !isFieldHidden(k, hiddenEnrichments));
  }
  const presentKeys = new Set(flattenedFields.map(([k]) => k));
  const fieldKeywords = (k: string): string[] =>
    highlightTerms ? keywordsForField(highlightTerms, k, presentKeys) : highlightKeywords;

  // Reset expanded values when event changes
  useEffect(() => {
    setExpandedValues(new Set());
  }, [event.id]);

  // Keyboard navigation
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      // Never intercept modified shortcuts (e.g. ⌘K CommandPalette, Ctrl+K, etc.)
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      // Don't capture if user is typing in an input, select, contentEditable, or CodeMirror editor
      const target = e.target as HTMLElement | null;
      if (
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        target instanceof HTMLSelectElement ||
        target?.isContentEditable
      ) {
        return;
      }
      if (target?.closest?.('.cm-editor')) return;

      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowUp' || e.key === 'k') {
        e.preventDefault();
        onNavigate('prev');
      } else if (e.key === 'ArrowDown' || e.key === 'j') {
        e.preventDefault();
        onNavigate('next');
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose, onNavigate]);

  // Resize handling (Carbon-19 P2-7: read widthRef.current and clean up document listeners on unmount)
  const resizeCleanupRef = useRef<(() => void) | null>(null);
  const handleResizeStart = useCallback((e: React.MouseEvent) => {
    e.preventDefault();
    resizeCleanupRef.current?.();
    isResizing.current = true;
    const startX = e.clientX;
    const startWidth = widthRef.current;

    const handleMouseMove = (e: MouseEvent) => {
      if (!isResizing.current) return;
      // Dragging left increases width (panel is on the right)
      const delta = startX - e.clientX;
      const newWidth = Math.min(MAX_WIDTH, Math.max(MIN_WIDTH, startWidth + delta));
      setWidth(newWidth);
    };

    const cleanup = () => {
      isResizing.current = false;
      document.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseup', handleMouseUp);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
      resizeCleanupRef.current = null;
    };

    const handleMouseUp = () => {
      cleanup();
      // Persist using ref to get the latest width (avoids stale closure)
      try { localStorage.setItem(STORAGE_KEY, String(widthRef.current)); } catch { /* ignore */ }
    };

    resizeCleanupRef.current = cleanup;
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
    document.addEventListener('mousemove', handleMouseMove);
    document.addEventListener('mouseup', handleMouseUp);
  }, []);

  // Persist width and tear down any active drag listeners on unmount
  useEffect(() => {
    return () => {
      resizeCleanupRef.current?.();
      try { localStorage.setItem(STORAGE_KEY, String(widthRef.current)); } catch { /* ignore */ }
    };
  }, []);

  const copyToClipboard = useCallback((text: string, fieldName: string) => {
    void copyText(text).then((ok) => {
      if (ok) {
        setCopiedField(fieldName);
        setTimeout(() => setCopiedField(null), 1500);
      }
    });
  }, []);

  // OCSF preserves the original line in `raw_data`; UDM uses `message` and
  // legacy rows may expose `_raw`. Structured telemetry falls back to a
  // synthetic JSON record (NAN-1568/NAN-4951).
  const rawView = resolveRawView(displayFields);
  const rawMessage = rawView && !rawView.synthetic ? rawView.text : undefined;
  const syntheticRaw = rawView?.synthetic ? rawView.text : null;

  // Full JSON
  const fullJson = JSON.stringify(displayFields, null, 2);

  // Group fields by category for the Fields tab (shared with the inline view).
  const fieldCategories = React.useMemo(
    () => buildFieldCategories(flattenedFields, knownSchemaFields, isOcsf),
    [flattenedFields, knownSchemaFields, isOcsf],
  );

  const tabs: { id: InspectorTab; label: string; count?: number }[] = [
    { id: 'fields', label: 'Fields', count: flattenedFields.length },
    { id: 'raw', label: 'Raw' },
    { id: 'json', label: 'JSON' },
  ];


  return (
    <div data-testid="event-inspector" className="flex-shrink-0 sticky top-[var(--search-sticky-top,0px)] border border-border rounded-r-lg overflow-hidden" style={{ width }}>
    <div
      className="search-workspace-section relative max-h-[calc(100dvh-var(--search-sticky-top,2.5rem)-5.5rem)] overflow-y-auto"
      style={{ background: 'var(--card)' }}
    >
      {/* Resize handle */}
      <div
        className="absolute left-0 top-0 bottom-0 w-1 cursor-col-resize hover:bg-primary/40 active:bg-primary/60 z-10 flex items-center justify-center"
        onMouseDown={handleResizeStart}
      >
        <GripVertical className="w-3 h-3 text-muted-foreground/20 translate-x-[-4px]" />
      </div>

      {/* Header */}
      <div className="flex items-center justify-between px-3 py-2.5 sticky top-0 z-10" style={{ background: 'var(--card)' }}>
        <div className="min-w-0">
          <div className="min-w-0">
            <div className="search-console-section-header truncate"><ScanEye />Event Inspector</div>
            <div className="mt-1 flex items-center gap-2 min-w-0">
              <div className="search-console-section-meta truncate">
                {formatUTCShort(event.timestamp)}
              </div>
              {eventIndex !== undefined && totalCount !== undefined && (
                <Badge variant="outline" className="text-[10px] px-1.5 py-0 border-border shrink-0">
                  {eventIndex + 1} / {totalCount}
                </Badge>
              )}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-0 shrink-0 text-muted-foreground">
          {traceId && (
            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <button
                    type="button"
                    onClick={() => navigate(`/trace/${encodeURIComponent(traceId)}`)}
                    className="h-5 px-1.5 mr-1 flex items-center gap-1 rounded-sm cursor-pointer text-primary bg-primary/10 hover:bg-primary/16 transition-colors text-[10px] font-medium"
                  >
                    <GitBranch className="w-3 h-3" />
                    <span>Trace</span>
                  </button>
                </TooltipTrigger>
                <TooltipContent side="bottom" className="text-xs">View distributed trace</TooltipContent>
              </Tooltip>
            </TooltipProvider>
          )}
          <TooltipProvider>
            <Tooltip>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  onClick={() => onNavigate('prev')}
                  className="w-5 h-5 flex items-center justify-center rounded-sm cursor-pointer hover:bg-foreground/5 hover:text-foreground transition-colors"
                >
                  <ChevronLeft className="w-3 h-3" />
                </button>
              </TooltipTrigger>
              <TooltipContent side="bottom" className="text-xs">Previous event (↑)</TooltipContent>
            </Tooltip>
          </TooltipProvider>
          <TooltipProvider>
            <Tooltip>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  onClick={() => onNavigate('next')}
                  className="w-5 h-5 flex items-center justify-center rounded-sm cursor-pointer hover:bg-foreground/5 hover:text-foreground transition-colors"
                >
                  <ChevronRight className="w-3 h-3" />
                </button>
              </TooltipTrigger>
              <TooltipContent side="bottom" className="text-xs">Next event (↓)</TooltipContent>
            </Tooltip>
          </TooltipProvider>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close inspector"
            className="w-5 h-5 flex items-center justify-center rounded-sm cursor-pointer hover:bg-foreground/5 hover:text-foreground transition-colors"
          >
            <X className="w-3 h-3" />
          </button>
        </div>
      </div>

      {/* Key fields summary */}
      <div className="px-3 py-2 sticky top-[45px] z-10" style={{ background: 'var(--card)' }}>
        <div className="flex flex-wrap gap-1 font-mono text-[10.5px]">
          {chipSpecs.map((spec) => {
            const { label: displayField, field, value } = readKeyChip(spec, displayFields);
            const accent = spec.accent;
            if (!value || isClickHouseDefault(value, field)) return null;
            return (
              <span
                key={spec.label}
                className={`inline-flex rounded-sm overflow-hidden border transition-colors ${
                  accent ? 'border-primary/25 hover:border-primary/50' : 'border-border hover:border-border/80'
                }`}
              >
                <span
                  className={`px-1.5 py-0 border-r ${
                    accent
                      ? 'bg-primary/15 text-primary border-primary/25'
                      : 'text-muted-foreground bg-foreground/[0.03] border-border'
                  }`}
                >
                  {displayField}
                </span>
                <span className={`px-1.5 py-0 ${accent ? 'text-primary font-semibold' : 'text-str'}`}>
                  <FieldValueMenu
                    fieldName={field}
                    knownSchemaFields={knownSchemaFields}
                    isOcsf={isOcsf}
                    value={value}
                    displayValue={formatValue(value)}
                    onAddToQuery={onAddToQuery}
                    onSetQuery={onSetQuery}
                    query={query}
                    highlightKeywords={[]}
                    className={accent ? 'text-primary font-semibold' : 'text-str'}
                    notebookActive={notebookActive}
                    onAddToNotebook={onAddToNotebook}
                    eventTimestamp={eventClickTimestamp}
                  />
                </span>
              </span>
            );
          })}
        </div>
        {(() => {
          const guards = extractRowIdentityGuards(displayFields);
          if (guards.length === 0) return null;
          return (
            <div className="mt-2 space-y-1.5">
              {guards.map(({ scope, guard }) => (
                <IdentityConfidenceGuard key={scope} guard={guard} compact />
              ))}
            </div>
          );
        })()}
      </div>

      {/* Tabs */}
      <div className="px-3 py-2 border-b border-border sticky top-[73px] z-10" style={{ background: 'var(--card)' }}>
        <div className="inline-flex items-center gap-0.5 p-0.5 rounded-md bg-foreground/[0.03] border border-border w-fit">
          {tabs.map(tab => (
            <button
              key={tab.id}
              data-testid={`inspector-tab-${tab.id}`}
              onClick={() => setActiveTab(tab.id)}
              className={`h-auto py-0.5 px-2.5 rounded-sm text-[10.5px] font-mono tracking-[0.08em] font-semibold transition-colors inline-flex items-center gap-1 ${
                activeTab === tab.id
                  ? 'bg-primary/15 text-primary ring-1 ring-primary/25'
                  : 'text-muted-foreground hover:text-foreground'
              }`}
            >
              {tab.label}
              {tab.count !== undefined && (
                <span className="text-[9.5px] opacity-70">{tab.count}</span>
              )}
            </button>
          ))}
        </div>
      </div>

      {/* Content */}
      <div>
        {isLoadingFullData && (
          <div className="flex items-center gap-2 px-4 py-2 text-xs text-muted-foreground border-b border-border/30">
            <div className="w-3 h-3 border-2 border-muted-foreground/30 border-t-muted-foreground rounded-full animate-spin" />
            Hydrating full event...
          </div>
        )}

        {activeTab === 'fields' && (
          <div className="divide-y divide-border/20">
            {fieldCategories.map(category => (
              <div key={category.label}>
                <div className="px-4 py-1.5 bg-muted/30 sticky top-0 z-[1]">
                  <TooltipProvider>
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <span className={`text-[10px] font-semibold uppercase tracking-wider cursor-default ${category.color}`}>
                          {category.label}
                          <span className="text-muted-foreground ml-1">({category.fields.length})</span>
                        </span>
                      </TooltipTrigger>
                      <TooltipContent side="right" className="text-xs max-w-60">
                        {category.tooltip}
                      </TooltipContent>
                    </Tooltip>
                  </TooltipProvider>
                </div>
                <div className="text-xs font-mono">
                  {category.fields
                    .filter(([, v]) => !(Array.isArray(v) && (v as unknown[]).length === 0))
                    .map(([k, v]) => {
                      const displayValue = formatValue(v);
                      const detailKey = `inspector:${k}`;
                      const isValueExpanded = expandedValues.has(detailKey);
                      const shouldTruncate = !isValueExpanded && displayValue.length > 200;
                      const truncatedValue = shouldTruncate ? displayValue.substring(0, 200) : displayValue;

                      return (
                        <div
                          key={k}
                          className="group hover:bg-muted/20 px-4 py-1.5 flex flex-col gap-0.5"
                        >
                          {/* Key: full name always visible on its own line —
                              wraps instead of truncating, no matter how long the
                              OCSF dotted path (or UDM name) is. */}
                          <div className="flex items-start gap-1 text-muted-foreground min-w-0">
                            <FieldName
                              name={k}
                              knownSchemaFields={knownSchemaFields}
                              isOcsf={isOcsf}
                              splitNamespace
                              namespaceClassName="opacity-50"
                              nameClassName="break-all leading-tight"
                            />
                            <button
                              onClick={() => copyToClipboard(displayValue, k)}
                              className="opacity-0 group-hover:opacity-100 transition-opacity flex-shrink-0 mt-px"
                              title="Copy value"
                            >
                              {copiedField === k ? (
                                <Check className="w-3 h-3 text-green-400" />
                              ) : (
                                <Copy className="w-3 h-3 text-muted-foreground hover:text-foreground" />
                              )}
                            </button>
                          </div>
                          {/* Value: full panel width on its own line, slightly
                              indented to separate it from the next field's key. */}
                          <div className="min-w-0 break-all whitespace-pre-wrap pl-3">
                            {(() => {
                              const distinctItems = extractDistinctPrimitiveArrayValues(v) ?? [];

                              if (distinctItems.length > 1) {
                                return (
                                  <span className="inline-flex flex-wrap items-baseline gap-x-1 gap-y-0.5">
                                    {distinctItems.map((item, idx) => (
                                      <React.Fragment key={`${k}:${idx}:${item}`}>
                                        <FieldValueMenu
                                          fieldName={k}
                                          knownSchemaFields={knownSchemaFields}
                                          isOcsf={isOcsf}
                                          value={item}
                                          displayValue={item}
                                          onAddToQuery={onAddToQuery}
                                          onSetQuery={onSetQuery}
                                          query={query}
                                          highlightKeywords={fieldKeywords(k)}
                                          className="text-str"
                                          notebookActive={notebookActive}
                                          onAddToNotebook={onAddToNotebook}
                                          eventTimestamp={eventClickTimestamp}
                                        />
                                        {idx < distinctItems.length - 1 && (
                                          <span className="text-muted-foreground/60 select-none">,</span>
                                        )}
                                      </React.Fragment>
                                    ))}
                                  </span>
                                );
                              }

                              return (
                                <>
                                  <FieldValueMenu
                                    fieldName={k}
                                    knownSchemaFields={knownSchemaFields}
                                    isOcsf={isOcsf}
                                    value={v}
                                    displayValue={truncatedValue}
                                    onAddToQuery={onAddToQuery}
                                    onSetQuery={onSetQuery}
                                    query={query}
                                    highlightKeywords={fieldKeywords(k)}
                                    className="text-str"
                                    notebookActive={notebookActive}
                                    onAddToNotebook={onAddToNotebook}
                                    eventTimestamp={eventClickTimestamp}
                                  />
                                  {shouldTruncate && (
                                    <button
                                      onClick={() => setExpandedValues(prev => new Set(prev).add(detailKey))}
                                      className="ml-1 text-muted-foreground hover:text-primary cursor-pointer"
                                      title="Show full value"
                                    >
                                      ...
                                    </button>
                                  )}
                                </>
                              );
                            })()}
                          </div>
                        </div>
                      );
                    })}
                </div>
              </div>
            ))}
          </div>
        )}

        {activeTab === 'raw' && (
          <div className="p-4">
            <div className="flex items-center justify-end gap-1 mb-2">
              <Button
                type="button"
                variant="ghost"
                size="xs"
                aria-label="Wrap long lines"
                aria-pressed={wrapRaw}
                data-testid="inspector-wrap-raw"
                title={wrapRaw ? 'Disable line wrap' : 'Wrap long lines'}
                className={cn(
                  'text-xs font-normal',
                  wrapRaw
                    ? 'bg-muted/60 text-foreground hover:bg-muted'
                    : 'text-muted-foreground hover:text-foreground',
                )}
                onClick={() => setWrapRaw((prev) => !prev)}
              >
                <WrapText className="w-3 h-3" aria-hidden="true" />
                <span>{wrapRaw ? 'Wrap' : 'No wrap'}</span>
              </Button>
              <Button
                variant="ghost"
                size="sm"
                className="h-6 px-2 gap-1 text-xs"
                data-testid="inspector-copy-raw"
                onClick={() => copyToClipboard(rawMessage || syntheticRaw || '', '_raw')}
              >
                {copiedField === '_raw' ? (
                  <><Check className="w-3 h-3" /> Copied</>
                ) : (
                  <><Copy className="w-3 h-3" /> Copy</>
                )}
              </Button>
            </div>
            {!rawMessage && syntheticRaw && (
              <div className="text-[10.5px] text-muted-foreground italic mb-1">
                Structured record from <Term id="otlp">OTLP</Term>. It has no raw text.
              </div>
            )}
            <pre
              data-testid="inspector-raw"
              className={cn(
                'text-xs font-mono text-foreground bg-muted/30 rounded-md p-3 border border-border/30',
                wrapRaw
                  ? 'whitespace-pre-wrap [overflow-wrap:anywhere]'
                  : 'whitespace-pre overflow-x-auto',
              )}
            >
              {rawMessage || syntheticRaw || <span className="text-muted-foreground italic">No raw message available</span>}
            </pre>
          </div>
        )}

        {activeTab === 'json' && (
          <div className="p-4">
            <div className="flex justify-end mb-2">
              <Button
                variant="ghost"
                size="sm"
                className="h-6 px-2 gap-1 text-xs"
                data-testid="inspector-copy-json"
                onClick={() => copyToClipboard(fullJson, '_json')}
              >
                {copiedField === '_json' ? (
                  <><Check className="w-3 h-3" /> Copied</>
                ) : (
                  <><Copy className="w-3 h-3" /> Copy</>
                )}
              </Button>
            </div>
            <pre data-testid="inspector-json" className="text-xs font-mono text-foreground whitespace-pre-wrap break-all bg-muted/30 rounded-lg p-3 border border-border/30 max-h-[calc(100vh-300px)] overflow-y-auto">
              {fullJson}
            </pre>
          </div>
        )}
      </div>

      {/* Footer with keyboard hints */}
      <div className="px-4 py-2 border-t border-border flex-shrink-0 flex items-center gap-3 text-[10px] text-muted-foreground sticky bottom-0 bg-card">
        <span><Kbd>↑↓</Kbd> step</span>
        <span><Kbd>Esc</Kbd> close</span>
      </div>
    </div>
    </div>
  );
}
