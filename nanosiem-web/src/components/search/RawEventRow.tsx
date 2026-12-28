// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { useMemo, useRef, useState } from 'react';
import { Check, ChevronRight, Copy } from 'lucide-react';
import { FieldName } from '@/components/ui/field-label';
import { copyText } from '@/lib/clipboard';
import { formatUTCShort } from '@/lib/date-utils';
import { extractRowEventTimestamp } from '@/lib/time-range';
import { cn } from '@/lib/utils';
import { formatVendorField } from '@/lib/vendor-fields';
import {
  buildFieldCategories,
  extractDistinctPrimitiveArrayValues,
  flattenEventFields,
} from './event-flatten';
import { buildEventRowLine, isOcsfInapplicableDefault } from './event-row-line';
import { FieldValueMenu } from './FieldValueMenu';
import { readKeyChip, type keyChipSpecs } from './key-chips';
import {
  highlightEventRowLine,
  keywordsForField,
  renderThemeEventRowLine,
  type HighlightTerms,
} from './keyword-highlight';
import { isTextSelectionGesture, recordPointerDown } from './text-selection';

/** One event in the raw results list. */
export interface RawEvent {
  id: string;
  timestamp: Date;
  hasEventTimestamp?: boolean;
  source: string;
  fields: Record<string, unknown>;
}

// Format value for display - handle objects, arrays, etc.
function formatValue(value: unknown): string {
  if (value === null || value === undefined) return '';
  // NAN-1466: Array(String) columns render as a comma-join, not a JSON blob;
  // nested arrays/objects still fall through to JSON.
  if (Array.isArray(value)) {
    if (value.every((v) => v === null || typeof v !== 'object')) {
      return value.filter((v) => v !== null && v !== undefined).map(String).join(', ');
    }
    return JSON.stringify(value, null, 2);
  }
  if (typeof value === 'object') {
    return JSON.stringify(value, null, 2);
  }
  return String(value);
}

// Format date & time cleanly into two stacked monospace lines for classic inline view
const formatInlineDateTime = (ts: Date) => {
  const d = ts instanceof Date ? ts : new Date(ts);
  if (Number.isNaN(d.getTime())) return { date: formatUTCShort(ts), time: '' };
  const month = d.getUTCMonth() + 1;
  const day = d.getUTCDate();
  const yr = String(d.getUTCFullYear()).slice(-2);
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  const ss = String(d.getUTCSeconds()).padStart(2, '0');
  const ms = String(d.getUTCMilliseconds()).padStart(3, '0');
  return { date: `${month}/${day}/${yr}`, time: `${hh}:${mm}:${ss}.${ms} UTC` };
};

const severityToneClass = (val: string) => {
  const low = val.toLowerCase();
  if (low === 'critical' || low === 'fatal') return 'text-destructive font-medium';
  if (low === 'high') return 'text-warning font-medium';
  if (low === 'medium' || low === 'warning' || low === 'warn' || low === 'low' || low === 'informational' || low === 'info') {
    return 'text-muted-foreground';
  }
  return 'text-str';
};

interface RawEventRowProps {
  result: RawEvent;
  /** Every column of the event, once fetched. */
  fullData?: Record<string, unknown>;
  isLoadingFullData: boolean;
  /** Inline mode expands the event in place; otherwise it opens the inspector. */
  isInlineMode: boolean;
  isExpanded: boolean;
  isSelected: boolean;
  isMessageExpanded: boolean;
  /** Keep the raw line visible while the event is expanded. */
  showRaw: boolean;
  fieldFilterText: string;
  /** `<event id>:<field>` keys of long values shown in full. */
  expandedDetailValues: ReadonlySet<string>;
  isOcsf: boolean;
  knownSchemaFields: ReadonlySet<string>;
  chipSpecs: ReturnType<typeof keyChipSpecs>;
  highlightTerms: HighlightTerms;
  notebookActive?: boolean;
  getQuery: () => string | undefined;
  onAddToQuery: (field: string, value: string, exclude: boolean, eventTimestamp?: Date) => void;
  onSetQuery?: (query: string) => void;
  onAddToNotebook?: (entityType: string, value: string) => void;
  onActivate: (result: RawEvent) => void;
  onHoverStart: (result: RawEvent) => void;
  onHoverEnd: () => void;
  onToggleMessage: (id: string) => void;
  onToggleRaw: (id: string) => void;
  onFieldFilterChange: (id: string, text: string) => void;
  onExpandValue: (detailKey: string) => void;
}

/**
 * One raw event. Memoized: the list around it re-renders on every scroll frame
 * and every key typed in the search box, so each prop must keep its identity
 * across those renders (callbacks through `useStableCallback`, the query
 * through `getQuery`). State that must survive the row scrolling out of view
 * lives in `RawEventsView`.
 */
export const RawEventRow = React.memo(function RawEventRow({
  result,
  fullData,
  isLoadingFullData,
  isInlineMode,
  isExpanded,
  isSelected,
  isMessageExpanded,
  showRaw,
  fieldFilterText,
  expandedDetailValues,
  isOcsf,
  knownSchemaFields,
  chipSpecs,
  highlightTerms,
  notebookActive,
  getQuery,
  onAddToQuery,
  onSetQuery,
  onAddToNotebook,
  onActivate,
  onHoverStart,
  onHoverEnd,
  onToggleMessage,
  onToggleRaw,
  onFieldFilterChange,
  onExpandValue,
}: RawEventRowProps) {
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [copiedJson, setCopiedJson] = useState(false);
  // Set when Enter/Space on the chevron already toggled, so the browser's
  // synthesized click for that key press does not toggle it back.
  const keyActivatedRef = useRef(false);

  // Merge: start with query result fields (includes computed fields from
  // commands like prevalence), then overlay full ClickHouse data on expand
  const displayFields = useMemo(
    () => (fullData ? { ...result.fields, ...fullData } : result.fields),
    [result.fields, fullData],
  );
  // Extract the active schema's key fields for the summary chip row.
  const keyChips = chipSpecs.map((spec) => {
    const chip = readKeyChip(spec, displayFields);
    return {
      label: chip.label,
      apiField: chip.field,
      // NAN-6140: chip values can be arrays/objects (`[object Object]`
      // via a cast); keep the raw value for filters, format for display.
      value: chip.value,
      accent: spec.accent,
    };
  });
  const hasKeyFields = keyChips.some((c) => c.value !== undefined && c.value !== null && c.value !== '');
  const isRowOpen = isInlineMode ? isExpanded : isSelected;
  // RC3 P1-1: only pass an event timestamp when the row actually carries
  // a parseable timestamp (e.g. never fabricate "now" for `| fields` rows).
  const rowEventTimestamp =
    extractRowEventTimestamp(displayFields) ??
    (result.hasEventTimestamp === true ? result.timestamp : undefined);

  return (
    <div
      data-testid="event-row"
      className={`border-b border-border cursor-pointer transition-colors ${
        isRowOpen
          ? (isInlineMode
              ? 'bg-[color-mix(in_srgb,var(--primary)_7%,var(--card-2))] shadow-[inset_0_0_0_1px_color-mix(in_srgb,var(--primary)_22%,var(--border))]'
              : 'bg-primary/10')
          : (isInlineMode
              ? 'hover:bg-[color-mix(in_srgb,var(--primary)_4%,var(--card-2))]'
              : 'hover:bg-muted/20')
      }`}
      onMouseEnter={() => onHoverStart(result)}
      onMouseLeave={onHoverEnd}
      onMouseDown={recordPointerDown}
      onClick={(e) => {
        // Don't toggle/select the row when the click came from an
        // interactive child — the message "…" expander, value chips
        // (Radix menu triggers), copy buttons, etc. Those handle their
        // own action; without this guard they also fall through to the
        // row and (in inline mode) toggle the parsed-field breakdown.
        // NAN-3220: the raw text body and the expanded field table
        // ([data-row-text]) never toggle, so they stay selectable; the
        // timestamp/gutter toggles only on a plain click, never at the
        // end of a drag, double-click or while text is selected.
        if ((e.target as HTMLElement).closest('button, a, input, [aria-haspopup], [role="menuitem"], [data-stop-row-toggle], [data-row-text]')) {
          return;
        }
        if (isTextSelectionGesture(e)) return;
        onActivate(result);
      }}
    >
    {isInlineMode ? (() => {
      const dt = formatInlineDateTime(result.timestamp);
                    // Build compact Splunk-classic key = value strip: include class_name & severity alongside key chips
      const classicSummary: Array<{ label: string; apiField: string; rawValue: unknown; displayValue: string; tone?: string }> = [];
      const seenSummary = new Set<string>();
      const pushSummary = (label: string, apiField: string, rawVal: unknown, tone?: string) => {
        if (rawVal === undefined || rawVal === null || rawVal === '') return;
        const strVal = formatValue(rawVal);
        if (!strVal) return;
        if (seenSummary.has(apiField)) return;
        seenSummary.add(apiField);
        classicSummary.push({ label, apiField, rawValue: rawVal, displayValue: strVal, tone });
      };
      const srcVal = displayFields?.['metadata.log_source'] ?? displayFields?.source_type;
      if (srcVal) pushSummary('log_source', isOcsf ? 'metadata.log_source' : 'source_type', srcVal);
      if (displayFields?.severity) pushSummary('severity', 'severity', displayFields.severity, severityToneClass(String(displayFields.severity)));
      if (displayFields?.status && !(isOcsf && isOcsfInapplicableDefault('status', displayFields.status, displayFields))) {
        pushSummary('status', 'status', displayFields.status);
      }
      for (const chip of keyChips) {
        if (chip.value !== undefined && chip.value !== null && chip.value !== '') {
          const shortLabel = chip.label === 'metadata.log_source' ? 'log_source' : chip.label;
          pushSummary(shortLabel, chip.apiField, chip.value);
        }
      }
      if (displayFields?.class_name) pushSummary('class_name', 'class_name', displayFields.class_name);

      return (
        <div className="grid grid-cols-[28px_minmax(0,1fr)] sm:grid-cols-[28px_142px_minmax(0,1fr)] items-start">
          {/* Col 1: disclosure chevron */}
          <button
            type="button"
            aria-expanded={isRowOpen}
            aria-label={isRowOpen ? 'Collapse event' : 'Expand event'}
            className="mt-2 ml-1.5 inline-flex h-5 w-5 flex-shrink-0 items-center justify-center rounded-sm text-muted-foreground hover:bg-foreground/10 hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary"
            onClick={(e) => {
              e.stopPropagation();
              if (e.detail === 0 && keyActivatedRef.current) {
                keyActivatedRef.current = false;
                return;
              }
              onActivate(result);
            }}
            onKeyDown={(e) => {
              if (e.key !== 'Enter' && e.key !== ' ') return;
              e.preventDefault();
              e.stopPropagation();
              if (e.repeat) return;
              keyActivatedRef.current = true;
              onActivate(result);
            }}
            onKeyUp={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                setTimeout(() => { keyActivatedRef.current = false; }, 0);
              }
            }}
            onBlur={() => { keyActivatedRef.current = false; }}
          >
            <ChevronRight className={`w-3.5 h-3.5 transition-transform duration-150 ${isRowOpen ? 'rotate-90 text-foreground' : ''}`} />
          </button>

          {/* Col 2: stacked Date + Time (direct nextElementSibling of chevron) */}
          <div className="px-2 pt-2 pb-1 sm:py-2 text-[11.5px] font-mono leading-[1.45] text-muted-foreground">
            <div className="text-foreground/85">{dt.date}</div>
            <div className="text-muted-foreground text-[11px]">{dt.time}</div>
          </div>

          {/* Col 3: Event body, inline key = value strip, and Field | Value expansion */}
          <div className="col-span-2 sm:col-span-1 px-2.5 pt-0.5 pb-2.5 sm:py-2 min-w-0">
            {(!isRowOpen || showRaw) && (() => {
              const displayValue = buildEventRowLine(displayFields, false, isOcsf);
              if (!displayValue) return null;
              const isLongMessage = displayValue.length > 500;
              const shouldTruncate = !isMessageExpanded && isLongMessage;
              return (
                <div data-testid="event-raw-line" data-row-text className="text-foreground font-mono text-[12px] leading-[1.6] break-words whitespace-pre-wrap cursor-text select-text">
                  {renderThemeEventRowLine(displayFields, highlightTerms, shouldTruncate ? 500 : Infinity, isOcsf)}
                  {isLongMessage && (
                    <button
                      type="button"
                      onClick={(e) => { e.stopPropagation(); onToggleMessage(result.id); }}
                      className="ml-1 inline-flex items-center px-1 rounded-sm align-baseline whitespace-nowrap text-muted-foreground hover:text-primary hover:bg-foreground/10 cursor-pointer select-none"
                      aria-expanded={isMessageExpanded}
                      aria-label={isMessageExpanded ? 'Collapse message' : 'Expand message'}
                      title={isMessageExpanded ? 'Collapse' : 'Expand'}
                    >
                      {isMessageExpanded ? 'less' : '…'}
                    </button>
                  )}
                </div>
              );
            })()}

            {/* Splunk-classic compact key = value strip (always visible; anchors open rows without repeating raw JSON) */}
            {classicSummary.length > 0 && (
              <div className={cn('flex flex-wrap gap-x-4 gap-y-1 text-[11.5px] font-sans', (!isRowOpen || showRaw) && 'mt-1.5')}>
                {classicSummary.slice(0, 9).map((item) => (
                  <span key={item.apiField} className="inline-flex items-baseline gap-1">
                    <span className="text-muted-foreground">{item.label} =</span>
                    <FieldValueMenu
                      fieldName={item.apiField}
                      value={item.rawValue}
                      displayValue={item.displayValue}
                      onAddToQuery={onAddToQuery}
                      onSetQuery={onSetQuery}
                      getQuery={getQuery}
                      highlightKeywords={[]}
                      className={item.tone ?? 'text-str'}
                      notebookActive={notebookActive}
                      onAddToNotebook={onAddToNotebook}
                      eventTimestamp={rowEventTimestamp}
                    />
                  </span>
                ))}
              </div>
            )}

            {/* Splunk-classic bordered Field | Value inline expansion table */}
            {isExpanded && (() => {
              const flattenedFields = displayFields ? flattenEventFields(displayFields, isOcsf, '', knownSchemaFields) : [];
              const categories = buildFieldCategories(flattenedFields, knownSchemaFields, isOcsf);
              const presentKeys = new Set(flattenedFields.map(([fk]) => fk));
              const fieldFilter = fieldFilterText.trim().toLowerCase();

              let totalDisplayFields = 0;
              const rows: Array<{
                key: string;
                value: unknown;
                displayValue: string;
              }> = [];
              for (const cat of categories) {
                for (const [k, v] of cat.fields) {
                  if (Array.isArray(v) && v.length === 0) continue;
                  totalDisplayFields += 1;
                  const dv = formatValue(v);
                  const displayKey = formatVendorField(k, { knownSchemaFields, isOcsf }).displayName;
                  if (
                    fieldFilter &&
                    !k.toLowerCase().includes(fieldFilter) &&
                    !displayKey.toLowerCase().includes(fieldFilter) &&
                    !dv.toLowerCase().includes(fieldFilter)
                  ) {
                    continue;
                  }
                  rows.push({
                    key: k,
                    value: v,
                    displayValue: dv,
                  });
                }
              }

              return (
                <div
                  data-row-text
                  className="mt-1.5 rounded-lg border border-border-2 bg-card dark:bg-inspector overflow-hidden cursor-auto"
                >
                  {/* Action/filter toolbar */}
                  <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 bg-card-2/80 border-b border-border text-[11px]">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-muted-foreground font-medium">
                        {rows.length}{fieldFilter ? ` / ${totalDisplayFields}` : ''} fields
                      </span>
                      <input
                        type="text"
                        value={fieldFilterText}
                        onChange={(e) => onFieldFilterChange(result.id, e.target.value)}
                        placeholder="Filter fields..."
                        aria-label="Filter expanded fields"
                        className="h-5 w-36 sm:w-48 rounded-sm border border-input-border bg-input px-1.5 text-[11px] text-foreground placeholder:text-muted-foreground/70 focus:outline-none focus:ring-1 focus:ring-primary"
                      />
                    </div>
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onToggleRaw(result.id);
                        }}
                        aria-pressed={showRaw}
                        className={cn(
                          'inline-flex items-center gap-1 px-1.5 py-0.5 rounded-sm text-[11px] transition-colors',
                          showRaw
                            ? 'bg-primary/12 text-primary font-medium'
                            : 'text-muted-foreground hover:text-foreground hover:bg-foreground/10',
                        )}
                        title={showRaw ? 'Hide raw event line' : 'Show raw event line'}
                      >
                        {showRaw ? 'Hide raw' : 'Raw'}
                      </button>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          void copyText(JSON.stringify(displayFields ?? {}, null, 2)).then((ok) => {
                            if (ok) {
                              setCopiedJson(true);
                              setTimeout(() => setCopiedJson(false), 1500);
                            }
                          });
                        }}
                        className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-sm text-[11px] text-muted-foreground hover:text-foreground hover:bg-foreground/10 transition-colors"
                        title="Copy event JSON"
                      >
                        {copiedJson ? (
                          <>
                            <Check className="w-3 h-3 text-success" />
                            <span>Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-3 h-3" />
                            <span>Copy JSON</span>
                          </>
                        )}
                      </button>
                    </div>
                  </div>

                  {isLoadingFullData && !fullData ? (
                    <div className="flex items-center gap-2 px-3 py-2.5 text-xs text-muted-foreground">
                      <div className="w-3 h-3 border-2 border-muted-foreground/30 border-t-muted-foreground rounded-full animate-spin" />
                      Loading fields...
                    </div>
                  ) : (
                    <>
                      {isLoadingFullData && (
                        <div className="flex items-center gap-2 px-3 py-1.5 text-xs text-muted-foreground border-b border-border/50">
                          <div className="w-3 h-3 border-2 border-muted-foreground/30 border-t-muted-foreground rounded-full animate-spin" />
                          Loading remaining fields...
                        </div>
                      )}
                      {/* Field | Value column headers */}
                      <div className="hidden md:grid md:grid-cols-[240px_minmax(0,1fr)] text-[11px] font-medium text-muted-foreground px-2.5 py-1.5 border-b border-border/80 bg-panel">
                        <span>Field</span>
                        <span>Value</span>
                      </div>
                      {rows.length === 0 ? (
                        <div className="px-3 py-2 text-xs text-muted-foreground">
                          No fields matching "{fieldFilterText}"
                        </div>
                      ) : (
                        <div className="divide-y divide-border/45">
                          {rows.map((row) => {
                            const detailKey = `${result.id}:${row.key}`;
                            const isValueExpanded = expandedDetailValues.has(detailKey);
                            const shouldTruncate = !isValueExpanded && row.displayValue.length > 220;
                            const truncatedValue = shouldTruncate
                              ? row.displayValue.substring(0, 220)
                              : row.displayValue;
                            return (
                              <div
                                key={row.key}
                                className="group/irow hover:bg-[color-mix(in_srgb,var(--primary)_6%,transparent)] px-2.5 py-1 grid grid-cols-1 md:grid-cols-[240px_minmax(0,1fr)] gap-0.5 md:gap-2 items-baseline text-[12px]"
                              >
                                <div className="flex items-start gap-1 text-foreground/90 min-w-0 pr-2">
                                  <FieldName
                                    name={row.key}
                                    knownSchemaFields={knownSchemaFields}
                                    isOcsf={isOcsf}
                                    splitNamespace
                                    namespaceClassName="text-muted-foreground/75"
                                    nameClassName="break-all leading-snug"
                                  />
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void copyText(row.displayValue).then((ok) => {
                                        if (ok) {
                                          setCopiedField(row.key);
                                          setTimeout(() => setCopiedField((prev) => (prev === row.key ? null : prev)), 1500);
                                        }
                                      });
                                    }}
                                    className="opacity-0 group-hover/irow:opacity-100 transition-opacity flex-shrink-0 mt-0.5"
                                    title="Copy value"
                                  >
                                    {copiedField === row.key ? (
                                      <Check className="w-3 h-3 text-success" />
                                    ) : (
                                      <Copy className="w-3 h-3 text-muted-foreground hover:text-foreground" />
                                    )}
                                  </button>
                                </div>
                                <div className="min-w-0 font-mono text-[12px] break-all whitespace-pre-wrap">
                                  {(() => {
                                    const distinctItems = extractDistinctPrimitiveArrayValues(row.value) ?? [];

                                    if (distinctItems.length > 1) {
                                      return (
                                        <span className="inline-flex flex-wrap items-baseline gap-x-1 gap-y-0.5">
                                          {distinctItems.map((item, idx) => (
                                            <React.Fragment key={`${detailKey}:${idx}:${item}`}>
                                              <FieldValueMenu
                                                fieldName={row.key}
                                                knownSchemaFields={knownSchemaFields}
                                                isOcsf={isOcsf}
                                                value={item}
                                                displayValue={item}
                                                onAddToQuery={onAddToQuery}
                                                onSetQuery={onSetQuery}
                                                getQuery={getQuery}
                                                highlightKeywords={keywordsForField(highlightTerms, row.key, presentKeys)}
                                                className="text-str"
                                                notebookActive={notebookActive}
                                                onAddToNotebook={onAddToNotebook}
                                                eventTimestamp={rowEventTimestamp}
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
                                          fieldName={row.key}
                                          knownSchemaFields={knownSchemaFields}
                                          isOcsf={isOcsf}
                                          value={row.value}
                                          displayValue={truncatedValue}
                                          onAddToQuery={onAddToQuery}
                                          onSetQuery={onSetQuery}
                                          getQuery={getQuery}
                                          highlightKeywords={keywordsForField(highlightTerms, row.key, presentKeys)}
                                          className="text-str"
                                          notebookActive={notebookActive}
                                          onAddToNotebook={onAddToNotebook}
                                          eventTimestamp={rowEventTimestamp}
                                        />
                                        {shouldTruncate && (
                                          <button
                                            type="button"
                                            onClick={(e) => {
                                              e.stopPropagation();
                                              onExpandValue(detailKey);
                                            }}
                                            className="ml-1 inline-flex items-center px-1 rounded-sm align-baseline whitespace-nowrap text-muted-foreground hover:text-primary hover:bg-foreground/10 cursor-pointer"
                                            title="Show full value"
                                          >
                                            …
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
                      )}
                    </>
                  )}
                </div>
              );
            })()}
          </div>
        </div>
      );
    })() : (
    <div className="px-3 py-2">
        {/* Timestamp row on top — expand chevron + date */}
        <div className="text-muted-foreground text-[11.5px] font-mono mb-1 flex items-center gap-1">
          <button
            type="button"
            aria-expanded={isRowOpen}
            aria-label="Open event in inspector"
            className="-ml-0.5 inline-flex h-4 w-4 flex-shrink-0 items-center justify-center rounded-sm text-muted-foreground hover:bg-foreground/10 hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary"
            onClick={(e) => {
              e.stopPropagation();
              if (e.detail === 0 && keyActivatedRef.current) {
                keyActivatedRef.current = false;
                return;
              }
              onActivate(result);
            }}
            onKeyDown={(e) => {
              if (e.key !== 'Enter' && e.key !== ' ') return;
              e.preventDefault();
              e.stopPropagation();
              if (e.repeat) return;
              keyActivatedRef.current = true;
              onActivate(result);
            }}
            onKeyUp={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                setTimeout(() => { keyActivatedRef.current = false; }, 0);
              }
            }}
            onBlur={() => { keyActivatedRef.current = false; }}
          >
            <ChevronRight className={`w-3 h-3 transition-transform ${isRowOpen ? 'rotate-90 text-primary' : ''}`} />
          </button>
          <span>{formatUTCShort(result.timestamp)}</span>
        </div>
        {/* Event body below */}
        {(() => {
          const displayValue = buildEventRowLine(displayFields, false, isOcsf);
          if (!displayValue) return null;
          const isLongMessage = displayValue.length > 500;
          const shouldTruncate = !isMessageExpanded && isLongMessage;
          const messageDisplayValue = shouldTruncate
            ? displayValue.substring(0, 500)
            : displayValue;
          const hasTerms = highlightTerms.free.length > 0 || highlightTerms.scoped.length > 0;
          return (
            <div data-row-text className="text-foreground font-mono text-[12px] leading-[1.55] break-words whitespace-pre-wrap cursor-text select-text">
              {hasTerms
                ? highlightEventRowLine(displayFields, highlightTerms, shouldTruncate ? 500 : Infinity, isOcsf)
                : messageDisplayValue}
              {isLongMessage && (
                <button
                  type="button"
                  onClick={(e) => { e.stopPropagation(); onToggleMessage(result.id); }}
                  className="ml-1 inline-flex items-center px-1 rounded-sm align-baseline whitespace-nowrap text-muted-foreground hover:text-primary hover:bg-foreground/10 cursor-pointer select-none"
                  aria-expanded={isMessageExpanded}
                  aria-label={isMessageExpanded ? 'Collapse message' : 'Expand message'}
                  title={isMessageExpanded ? 'Collapse' : 'Expand'}
                >
                  {isMessageExpanded ? 'less' : '…'}
                </button>
              )}
            </div>
          );
        })()}
        {/* Key fields summary row (profile-aware) */}
        {hasKeyFields && (() => {
          return (
            <div className="flex flex-wrap gap-1 mt-3 font-mono text-[10.5px]">
              {keyChips.map(({ label: field, apiField, value, accent }) => {
                if (!value || formatValue(value) === '') return null;
                return (
                  <span
                    key={field}
                    className={cn(
                      'inline-flex rounded-sm overflow-hidden border transition-colors',
                      accent ? 'border-primary/25 hover:border-primary/50' : 'border-border hover:border-border/80',
                    )}
                  >
                    <span
                      className={cn(
                        'px-1.5 py-0 border-r',
                        accent
                          ? 'bg-primary/15 text-primary border-primary/25'
                          : 'text-muted-foreground bg-foreground/[0.03] border-border',
                      )}
                    >
                      {field}
                    </span>
                    <span className={cn('px-1.5 py-0', accent ? 'text-primary font-semibold' : 'text-str')}>
                      <FieldValueMenu
                        fieldName={apiField}
                        value={value}
                        displayValue={formatValue(value)}
                        onAddToQuery={onAddToQuery}
                        onSetQuery={onSetQuery}
                        getQuery={getQuery}
                        highlightKeywords={[]}
                        className={accent ? 'text-primary font-semibold' : 'text-str'}
                        notebookActive={notebookActive}
                        onAddToNotebook={onAddToNotebook}
                        eventTimestamp={rowEventTimestamp}
                      />
                    </span>
                  </span>
                );
              })}
            </div>
          );
        })()}
    </div>
    )}
  </div>
  );
});
