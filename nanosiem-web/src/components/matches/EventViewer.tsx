// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-483 — expandable contributing-events viewer for the Matches detail pane.
// Ports the pagination + all-field inspection pattern from the pre-redesign
// DetectionMatches EventViewer into the new density. Field categorisation
// (metadata / prevalence / enriched / lookup / ext / UDM) matches Search.

import { Term } from '@/components/ui/term';
import { FieldName } from '@/components/ui/field-label';
import { formatVendorField, isInternalBookkeepingField } from '@/lib/vendor-fields';
import { useMemo, useState } from 'react';
import { Check, ChevronDown, ChevronRight, ChevronLeft, Copy, History } from 'lucide-react';
import { cn, isClickHouseDefault } from '@/lib/utils';
import { useToast } from '@/hooks/use-toast';
import {
  epochToDate, eventWindowLabel, extractEventTime, eventLatency, isAggregateRow, parseStringOrEpochTimestamp, resolveEventPath, topUpPreviewPairs,
} from './helpers';
import { LatencyPill } from './LatencyPill';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { schemaFieldCandidates, type SchemaProfileId, type SemanticField } from '@/lib/schema-fields';
import { isGeoEnrichmentField, isIocField } from '@/lib/enrichment-fields';

// Preview key-fields — priority order. A row picks the first N non-empty
// values so it works across every log source without a per-source column map.
// NAN-4903: concepts resolve through the profile-aware field map, the active
// profile's columns first, then the other profile's (events are flattened to
// dotted keys, so OCSF `src_endpoint.ip` is a flat key here).
const PREVIEW_CONCEPTS: readonly SemanticField[] = [
  'user',
  'srcIp',
  'destIp',
  'srcHost',
  'destHost',
  'httpMethod',
  'httpStatus',
  'url',
  'eventType',
  'processName',
  'fileHash',
  'filePath',
  'fileName',
];
// Non-concept keys: UDM aliases and AWS/CloudTrail raw names — surface only if
// the concepts above didn't fill the preview.
const PREVIEW_EXTRA_KEYS = ['status_code', 'event_id', 'eventName', 'sourceIPAddress', 'source_type'];

function previewKeys(profile: SchemaProfileId): string[] {
  const other: SchemaProfileId = profile === 'udm' ? 'ocsf' : 'udm';
  const out: string[] = [];
  for (const p of [profile, other]) {
    for (const key of PREVIEW_CONCEPTS) {
      for (const col of schemaFieldCandidates(p, key)) if (!out.includes(col)) out.push(col);
    }
  }
  for (const k of PREVIEW_EXTRA_KEYS) if (!out.includes(k)) out.push(k);
  return out;
}
const PREVIEW_MAX = 5;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function tryParseJsonStructured(v: unknown): Record<string, unknown> | Record<string, unknown>[] | null {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  const isObjStr = trimmed.startsWith('{') && trimmed.endsWith('}');
  const isArrStr = trimmed.startsWith('[{') && trimmed.endsWith(']');
  if (!isObjStr && !isArrStr) return null;
  try {
    const parsed = JSON.parse(trimmed);
    if (isPlainObject(parsed) && Object.keys(parsed).length > 0) {
      return parsed;
    }
    if (Array.isArray(parsed) && parsed.length > 0 && parsed.every(isPlainObject)) {
      return parsed;
    }
  } catch {
    // Keep original string when not valid JSON.
  }
  return null;
}

function flattenObject(obj: Record<string, unknown>, prefix = '', depth = 0): Array<{ key: string; value: unknown }> {
  if (depth > 8) return prefix ? [{ key: prefix, value: obj }] : [];
  return Object.entries(obj).flatMap(([k, v]) => {
    const key = prefix ? `${prefix}.${k}` : k;
    if (isPlainObject(v)) {
      return flattenObject(v, key, depth + 1);
    }
    if (Array.isArray(v) && v.length > 0 && v.every(isPlainObject)) {
      if (v.length === 1) {
        return flattenObject(v[0], key, depth + 1);
      }
      return v.flatMap((elem, idx) => flattenObject(elem, `${key}[${idx}]`, depth + 1));
    }
    // Avoid expanding raw log message payloads into fake schema keys.
    if (key !== 'message' && key !== 'raw_data' && key !== 'raw_log') {
      const parsed = tryParseJsonStructured(v);
      if (parsed) {
        if (Array.isArray(parsed)) {
          if (parsed.length === 1) {
            return flattenObject(parsed[0], key, depth + 1);
          }
          return parsed.flatMap((elem, idx) => flattenObject(elem, `${key}[${idx}]`, depth + 1));
        }
        return flattenObject(parsed, key, depth + 1);
      }
    }
    return [{ key, value: v }];
  });
}

// Category numbers match the existing Search field ordering.
function fieldCategory(name: string): number {
  if (name.startsWith('metadata.') || name === 'metadata') return 0;
  if (
    name.startsWith('_prevalence.') || name === '_prevalence' ||
    name === 'host_count' || name === 'is_rare' ||
    name === 'prevalence_score' || name === 'prevalence_type' ||
    name === 'prevalence_artifact' || name === 'total_occurrences' ||
    name === 'first_seen' || name === 'last_seen'
  ) return 1;
  // UDM `enriched_*`/`ioc_*`; OCSF `*.location.*`, `*.autonomous_system.*`,
  // `enrichments.*` / `enrichments[i].*` (NAN-5271).
  if (
    name.startsWith('enriched.') ||
    name === 'enrichments' ||
    name.startsWith('enrichments.') ||
    name.startsWith('enrichments[') ||
    isGeoEnrichmentField(name) ||
    isIocField(name)
  ) return 2;
  if (name.startsWith('lookup.') || name.startsWith('lookup_')) return 3;
  if (name.startsWith('ext.')) return 4;
  return 5;
}

function fieldKeyColor(name: string): string {
  const c = fieldCategory(name);
  if (c === 0) return 'text-amber-700 dark:text-amber-300/90';
  if (c === 1) return 'text-emerald-700 dark:text-emerald-400/90';
  if (name === 'risk_score' || name === 'risk_entity' || name === 'risk_factors') return 'text-orange-700 dark:text-orange-400/90';
  if (c === 2) return 'text-purple-700 dark:text-purple-400/90';
  if (c === 3) return 'text-cyan-700 dark:text-cyan-400/90';
  return 'text-muted-foreground';
}

// Engine / envelope plumbing (`_match_kind`, `_nano_window_start_ms`, …).
// Hidden from the analyst grid; the Raw JSON toggle still shows every key.
function isInternalField(key: string): boolean {
  return key.startsWith('_match_') || key.startsWith('_nano_') || isInternalBookkeepingField(key);
}

function visibleFieldEntries(event: Record<string, unknown>): Array<{ key: string; value: unknown }> {
  return flattenObject(event)
    .filter(({ key, value }) => {
      if (isInternalField(key)) return false;
      const isPrevalence = key.startsWith('_prevalence.') || key === '_prevalence' ||
        key === 'host_count' || key === 'is_rare' || key === 'prevalence_score' ||
        key === 'prevalence_type' || key === 'total_occurrences';
      return isPrevalence || !isClickHouseDefault(value, key);
    })
    .sort((a, b) => {
      const ca = fieldCategory(a.key);
      const cb = fieldCategory(b.key);
      if (ca !== cb) return ca - cb;
      return a.key.localeCompare(b.key);
    });
}

// Inline preview values are single-line; cap serialised objects so a large
// `ext` blob can't blow out the row height. The full value is still visible
// in the Raw JSON toggle below.
const FIELD_PREVIEW_MAX = 500;

// Time columns that may hold a numeric epoch (OCSF epoch-ms `time`,
// `event_time_ms`, or `min(time) as first_seen`); shown as UTC instead of a
// bare integer.
const EPOCH_DISPLAY_FIELDS = new Set([
  'first_seen', 'last_seen', '_first_seen', '_last_seen',
  'timestamp', 'time', 'time_dt', 'event_time_ms', 'event_time', 'eventTime', 'ingest_time', '_time',
  'window_start', 'window_end', '_window_start', '_window_end',
]);

function timeOf(v: unknown): Date | undefined {
  if (typeof v === 'string') {
    return parseStringOrEpochTimestamp(v);
  }
  return epochToDate(v);
}

/** `first_seen → last_seen UTC` for an aggregate row that carries both. */
function rowWindow(e: Record<string, unknown>): string | undefined {
  const first = timeOf(e.first_seen) ?? timeOf(e._first_seen);
  const last = timeOf(e.last_seen) ?? timeOf(e._last_seen);
  if (!first || !last) return undefined;
  return eventWindowLabel(first, last);
}

/** One-click copy of a field value; the check confirms. */
function CopyValueButton({ field, value }: { field: string; value: string }) {
  const { toast } = useToast();
  const [copied, setCopied] = useState(false);
  const copy = async (ev: React.MouseEvent) => {
    ev.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
      toast({ title: 'Copied', description: field });
    } catch {
      toast({ title: 'Copy failed', description: 'Clipboard unavailable.', variant: 'destructive' });
    }
  };
  return (
    <button
      type="button"
      onClick={copy}
      aria-label={`Copy ${field}`}
      title={`Copy ${field}`}
      className={cn(
        'ml-auto shrink-0 h-4 w-4 rounded-sm flex items-center justify-center text-muted-foreground',
        'hover:text-foreground hover:bg-foreground/[0.06] transition-opacity',
        copied ? 'opacity-100' : 'opacity-0 group-hover:opacity-100 focus-visible:opacity-100',
      )}
    >
      {copied
        ? <Check className="w-3 h-3 text-[var(--success)]" strokeWidth={1.5} />
        : <Copy className="w-3 h-3" strokeWidth={1.5} />}
    </button>
  );
}

function BackcheckBadge() {
  return (
    <span
      className="inline-flex items-center gap-1 h-[16px] leading-none px-1.5 rounded-sm font-mono text-[10px] text-muted-foreground border border-border"
      title="Found by the late-arrival backcheck: the events arrived after the scheduled run, so detection latency is not meaningful."
    >
      <History className="w-3 h-3 shrink-0" strokeWidth={1.5} />
      Backcheck
    </span>
  );
}

function isPrimitive(x: unknown): x is string | number | boolean {
  return typeof x === 'string' || typeof x === 'number' || typeof x === 'boolean';
}

function formatFieldValue(v: unknown, field: string): string {
  if (Array.isArray(v)) {
    if (v.length === 0) return '';
    const present = v.filter((x) => x !== null && x !== undefined);
    if (!present.every(isPrimitive)) return JSON.stringify(v);
    return present.map((x) => String(x).trim()).filter(Boolean).join(', ');
  }
  if (EPOCH_DISPLAY_FIELDS.has(field)) {
    const num = typeof v === 'number'
      ? v
      : (typeof v === 'string' && /^\d+$/.test(v.trim()) ? Number(v.trim()) : undefined);
    if (num !== undefined) {
      const d = epochToDate(num);
      if (d) return `${d.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
    }
  }
  return typeof v === 'object' ? JSON.stringify(v) : String(v);
}

function previewFormattedValue(v: unknown, field: string): string {
  if (v === undefined || v === null || isClickHouseDefault(v, field)) return '';
  const s = formatFieldValue(v, field);
  return s.length > FIELD_PREVIEW_MAX ? `${s.slice(0, FIELD_PREVIEW_MAX)}… (${s.length} chars)` : s;
}

function fullFormattedValue(v: unknown, field: string): string {
  if (v === undefined || v === null || isClickHouseDefault(v, field)) return '';
  return formatFieldValue(v, field);
}

function getFieldValue(event: Record<string, unknown>, field: string): string {
  // NAN-5300: matched events carry OCSF columns as FLAT dotted keys
  // (`"process.name"`); a pure nested walk dropped every one of them.
  const v = resolveEventPath(event, field);
  return previewFormattedValue(v, field);
}

interface EventViewerProps {
  events: Record<string, unknown>[];
  matchDetectedAt: Date;
  hoveredId: string | null;
  onHover: (id: string | null) => void;
  pageSize?: number;
  /** The match is a stats aggregate: a single row is its summary, not an event. */
  isAggregate?: boolean;
  /** True matched-event count (`event_count`); `events` may hold fewer. */
  totalEventCount?: number;
  /** The stored row holds fewer events than matched. */
  eventsTruncated?: boolean;
  /** Open the only row when there is exactly one (default on). */
  defaultExpandedSingle?: boolean;
}

export function EventViewer({
  events,
  matchDetectedAt,
  hoveredId,
  onHover,
  pageSize = 10,
  isAggregate = false,
  totalEventCount,
  eventsTruncated = false,
  defaultExpandedSingle = true,
}: EventViewerProps) {
  // Callers key the viewer by match id, so this re-initializes per match.
  const [expanded, setExpanded] = useState<Set<number>>(
    () => (defaultExpandedSingle && events.length === 1 ? new Set([0]) : new Set()),
  );
  const [page, setPage] = useState(0);
  const { profile } = useSchemaFieldMap();
  const previewKeyList = useMemo(() => previewKeys(profile), [profile]);

  const totalPages = Math.max(1, Math.ceil(events.length / pageSize));
  const start = page * pageSize;
  const end = Math.min(start + pageSize, events.length);
  const slice = events.slice(start, end);
  const hasAnyEventTime = useMemo(
    () => events.some((e) => extractEventTime(e) !== undefined),
    [events],
  );
  const hasAnyLatencyOrBackcheck = useMemo(
    () => events.some((e) => e._nano_late_arrival_backcheck === true || eventLatency(e, matchDetectedAt) !== null),
    [events, matchDetectedAt],
  );

  const toggle = (localIdx: number) => {
    const actualIdx = start + localIdx;
    setExpanded((s) => {
      const n = new Set(s);
      if (n.has(actualIdx)) n.delete(actualIdx);
      else n.add(actualIdx);
      return n;
    });
  };

  const aggregateSummary = isAggregate && events.length === 1;
  const truncated = eventsTruncated
    || (typeof totalEventCount === 'number' && totalEventCount > events.length);
  const rangeLabel = events.length === 0
    ? '0'
    : truncated
      ? `${start + 1}–${end} of ${events.length} stored${
        typeof totalEventCount === 'number' && totalEventCount > events.length
          ? ` (${totalEventCount.toLocaleString()} matched · truncated)`
          : ' (truncated)'}`
      : `${start + 1}–${end} of ${events.length}`;

  return (
    <div className="rounded-md border border-border/70 overflow-hidden bg-card">
      <div className="px-2.5 py-1.5 flex items-center gap-2 border-b border-border/60">
        <span className="font-mono text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground font-semibold">
          {aggregateSummary
            ? <Term id="aggregate-match">Aggregate summary</Term>
            : <Term id="contributing-events">Contributing events</Term>}
        </span>
        {!aggregateSummary && (
          <span className="font-mono text-[10px] text-muted-foreground">{rangeLabel}</span>
        )}
        <div className="flex-1" />
        {totalPages > 1 && (
          <div className="flex items-center gap-1">
            <button
              type="button"
              disabled={page === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="h-5 w-5 rounded border border-border text-muted-foreground hover:text-foreground hover:bg-foreground/5 flex items-center justify-center disabled:opacity-40"
            >
              <ChevronLeft className="w-3 h-3" strokeWidth={2} />
            </button>
            <span className="font-mono text-[10px] text-muted-foreground px-1 tabular-nums">
              {page + 1} / {totalPages}
            </span>
            <button
              type="button"
              disabled={page >= totalPages - 1}
              onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
              className="h-5 w-5 rounded border border-border text-muted-foreground hover:text-foreground hover:bg-foreground/5 flex items-center justify-center disabled:opacity-40"
            >
              <ChevronRight className="w-3 h-3" strokeWidth={2} />
            </button>
          </div>
        )}
      </div>

      {events.length === 0 ? (
        <div className="px-3 py-4 text-center text-[10.5px] text-muted-foreground">No events to display.</div>
      ) : (
        <div className="divide-y divide-border/30">
          {slice.map((e, i) => {
            const actualIdx = start + i;
            const raw = e as Record<string, unknown>;
            const id = typeof raw.id === 'string' ? raw.id : `ev_${actualIdx}`;
            const t = extractEventTime(e);
            const lat = eventLatency(e, matchDetectedAt);
            const isExpanded = expanded.has(actualIdx);
            const backcheck = raw._nano_late_arrival_backcheck === true;
            const rowSpan = isAggregateRow(raw) ? rowWindow(raw) : undefined;
            const latencyCell = backcheck ? <BackcheckBadge /> : <LatencyPill latency={lat} />;
            const fieldEntries = isExpanded ? visibleFieldEntries(e) : [];
            const messageField = getFieldValue(e, 'message');

            const standardPairs: Array<[string, string]> = [];
            for (const k of previewKeyList) {
              if (standardPairs.length >= PREVIEW_MAX) break;
              const v = getFieldValue(e, k);
              if (v) standardPairs.push([k, v]);
            }
            // Aggregates carry mostly aliased columns (`probe_hits`, …): fill
            // the empty slots with those instead of stopping at the group key.
            const previewPairs = topUpPreviewPairs(e, standardPairs, PREVIEW_MAX);

            return (
              <div key={id}>
                <button
                  type="button"
                  onMouseEnter={() => onHover(id)}
                  onMouseLeave={() => onHover(null)}
                  onClick={() => toggle(i)}
                  className={cn(
                    'w-full flex items-start gap-2 px-2.5 py-1.5 cursor-pointer transition-colors text-left',
                    hoveredId === id ? 'bg-destructive/[0.08]' : 'hover:bg-foreground/[0.03]',
                  )}
                >
                  <span className="h-[16px] flex items-center shrink-0">
                    {isExpanded
                      ? <ChevronDown className="w-3 h-3 text-muted-foreground" strokeWidth={2} />
                      : <ChevronRight className="w-3 h-3 text-muted-foreground" strokeWidth={2} />}
                  </span>
                  {!aggregateSummary && (
                    <span className="h-[16px] leading-[16px] flex items-center font-mono text-[10px] text-muted-foreground/70 tabular-nums w-[30px] shrink-0">
                      #{actualIdx + 1}
                    </span>
                  )}
                  {aggregateSummary ? (
                    rowSpan && (
                      <span className="h-[16px] leading-[16px] flex items-center font-mono text-[10.5px] text-muted-foreground tabular-nums shrink-0">
                        {rowSpan}
                      </span>
                    )
                  ) : hasAnyEventTime ? (
                    <span className="h-[16px] leading-[16px] flex items-center font-mono text-[10.5px] text-muted-foreground tabular-nums w-[200px] shrink-0">
                      {t ? t.toISOString() : '—'}
                    </span>
                  ) : null}
                  {(backcheck || lat || (!aggregateSummary && hasAnyLatencyOrBackcheck)) && (
                    <div className="shrink-0 h-[16px] flex items-center">{latencyCell}</div>
                  )}
                  <div className="flex-1 min-w-0 flex flex-col gap-0.5">
                    <div className="min-h-[16px] flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[10.5px] leading-[16px]">
                      {previewPairs.length === 0 ? (
                        <span className="text-muted-foreground/60">no key fields</span>
                      ) : (
                        previewPairs.map(([k, v]) => (
                          <span key={k} className="inline-flex items-baseline gap-1 min-w-0">
                            <FieldName
                              name={k}
                              suffix=":"
                              isOcsf={profile === 'ocsf'}
                              className="text-muted-foreground/80 shrink-0"
                            />
                            <span className="text-foreground truncate max-w-[260px]">{v}</span>
                          </span>
                        ))
                      )}
                    </div>
                    {messageField && (
                      <div className="font-mono text-[11px] text-foreground/90 leading-[1.45] line-clamp-2 [overflow-wrap:anywhere]">
                        {messageField}
                      </div>
                    )}
                  </div>
                </button>

                {isExpanded && (
                  <div className="border-t border-border/40 bg-muted/[0.15] px-3 py-2.5">
                    {/* Event/detection time strip */}
                    <div className="mb-2 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[10px] leading-[16px]">
                      {(rowSpan || t) && (
                        <div className="h-[16px] flex items-center">
                          <span className="uppercase tracking-[0.12em] text-muted-foreground">{rowSpan ? 'Window' : 'Event'}</span>
                          <span className="ml-1.5 text-foreground tabular-nums">
                            {rowSpan ?? (t ? t.toISOString().replace('T', ' ').slice(0, 19) + ' UTC' : '')}
                          </span>
                        </div>
                      )}
                      <div className="h-[16px] flex items-center">
                        <span className="uppercase tracking-[0.12em] text-muted-foreground">Detected</span>
                        <span className="ml-1.5 text-foreground tabular-nums">
                          {matchDetectedAt.toISOString().replace('T', ' ').slice(0, 19)} UTC
                        </span>
                      </div>
                      {(backcheck || lat) && (
                        <div className="h-[16px] flex items-center">
                          {backcheck ? <BackcheckBadge /> : <LatencyPill latency={lat} label />}
                        </div>
                      )}
                    </div>

                    {/* Full field grid */}
                    <div className="@container">
                      <div className="grid grid-cols-1 @min-[720px]:grid-cols-2 gap-x-5 gap-y-1">
                        {fieldEntries.map(({ key: f, value: rawVal }) => {
                          const v = previewFormattedValue(rawVal, f);
                          if (!v) return null;
                          const isOcsfProfile = profile === 'ocsf';
                          const vendorInfo = formatVendorField(f, { isOcsf: isOcsfProfile });
                          return (
                            <div key={f} className="group flex items-start gap-2 border-b border-border/20 py-[3px] min-w-0">
                              <div className="flex-1 min-w-0 flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                                <FieldName
                                  name={f}
                                  suffix=":"
                                  isOcsf={isOcsfProfile}
                                  className={cn('min-w-[130px] max-w-full shrink-0 text-[10.5px] font-mono', fieldKeyColor(f))}
                                  nameClassName="[overflow-wrap:anywhere]"
                                />
                                <span className="flex-1 min-w-[160px] max-w-full text-[10.5px] font-mono text-foreground/90 [overflow-wrap:anywhere] leading-[1.5]">
                                  {v}
                                </span>
                              </div>
                              <CopyValueButton field={vendorInfo.displayName} value={fullFormattedValue(rawVal, f)} />
                            </div>
                          );
                        })}
                      </div>
                    </div>

                    {/* Raw JSON */}
                    <details className="mt-2.5">
                      <summary className="cursor-pointer text-[9.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground hover:text-foreground">
                        Raw JSON
                      </summary>
                      <pre className="mt-1.5 max-h-48 overflow-auto rounded border border-border/50 bg-foreground/[0.03] p-2 text-[10.5px] font-mono leading-[1.55] text-foreground whitespace-pre">
                        {JSON.stringify(e, null, 2)}
                      </pre>
                    </details>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
