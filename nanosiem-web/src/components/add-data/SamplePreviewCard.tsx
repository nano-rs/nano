// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Compact `Raw` | `Parsed OCSF` sample preview card for live onboarding (`NAN-6107`).
 *
 * Shows incoming raw log lines while waiting / synthesizing, then automatically
 * flips to the `Parsed OCSF` view the instant `parsedSamples` arrive from a
 * working parser. Expanded parsed rows render using the exact same OCSF
 * flattening, bucket grouping, and `namespace` / `leaf` field layout as
 * `SearchResults.tsx` so operators see events as they will appear in Search
 * (with an optional `JSON` tab per row).
 */

import { useEffect, useRef, useState } from 'react';
import { Check, ChevronDown, ChevronUp, Copy } from 'lucide-react';
import {
  buildFieldCategories,
  expandEventLeaves,
  splitFieldKey,
} from '@/components/search/event-flatten';
import { Term } from '@/components/ui/term';
import { copyText } from '@/lib/clipboard';
import { cn } from '@/lib/utils';

export interface SamplePreviewCardProps {
  rawSamples: string[];
  parsedSamples?: Record<string, unknown>[];
  /** Optional subtle provenance tag shown on Parsed OCSF view (e.g. "deterministic preview" or "pivt"). */
  sourceLabel?: string;
  testId?: string;
}

function getNested(obj: Record<string, unknown>, path: string): unknown {
  let cur: unknown = obj;
  for (const part of path.split('.')) {
    if (cur && typeof cur === 'object' && !Array.isArray(cur)) {
      cur = (cur as Record<string, unknown>)[part];
    } else if (Array.isArray(cur) && cur.length > 0 && typeof cur[0] === 'object' && cur[0] !== null) {
      cur = (cur[0] as Record<string, unknown>)[part];
    } else {
      return undefined;
    }
  }
  return cur;
}

/**
 * Ordered canonical OCSF dotted paths surfaced as summary chips on collapsed preview rows.
 * Always displays the real OCSF path (never invented shorthand aliases), matching Search Results.
 */
const SUMMARY_PATHS: ReadonlyArray<string> = [
  'finding_info.title',
  'src_endpoint.ip',
  'dst_endpoint.ip',
  'dst_endpoint.hostname',
  'device.hostname',
  'device.ip',
  'actor.user.name',
  'actor.user.email_addr',
  'user.name',
  'user.email_addr',
  'http_request.http_method',
  'http_request.url.path',
  'http_response.code',
  'firewall_rule.name',
  'file.path',
  'file.name',
  'process.name',
  'query.hostname',
  'disposition',
  'status',
  'evidences.file.path',
  'evidences.device.hostname',
  'evidences.device.ip',
  'evidences.actor.user.name',
  'evidences.user.name',
  'evidences.process.name',
];

function extractHighlights(evt: Record<string, unknown>): Array<{ path: string; value: string }> {
  const seenPaths = new Set<string>();
  const out: Array<{ path: string; value: string }> = [];
  for (const path of SUMMARY_PATHS) {
    if (seenPaths.has(path) || out.length >= 6) continue;
    const val = getNested(evt, path);
    if (typeof val === 'string' && val.trim().length > 0) {
      seenPaths.add(path);
      out.push({ path, value: val.trim() });
    } else if (typeof val === 'number' && Number.isFinite(val)) {
      seenPaths.add(path);
      out.push({ path, value: String(val) });
    }
  }
  return out;
}

function formatParsedTime(raw: unknown): string | null {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) {
    const ms = raw > 1e12 ? raw : raw * 1000;
    try {
      return new Date(ms).toISOString().slice(11, 19) + 'Z';
    } catch {
      return null;
    }
  }
  return null;
}

function formatFieldValue(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (Array.isArray(value)) {
    if (value.every((v) => v === null || typeof v !== 'object')) {
      return value.filter((v) => v !== null && v !== undefined).map(String).join(', ');
    }
    return JSON.stringify(value);
  }
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

/**
 * Flatten an OCSF event into Search-Results-compatible categories (matching `SearchResults.tsx`).
 */
function buildSearchStyleCategories(evt: Record<string, unknown>) {
  const leaves = expandEventLeaves(evt, new Set()).filter(([k, v]) => {
    if (k === 'raw_data' || k.startsWith('unmapped.')) return false;
    if (v === null || v === undefined || v === '') return false;
    if (Array.isArray(v) && v.length === 0) return false;
    return true;
  });
  return buildFieldCategories(leaves, new Set<string>(), true);
}

export function SamplePreviewCard({
  rawSamples,
  parsedSamples = [],
  sourceLabel,
  testId = 'first-event-raw-preview',
}: SamplePreviewCardProps) {
  const hasParsed = parsedSamples.length > 0;
  const [mode, setMode] = useState<'raw' | 'parsed'>(() => (hasParsed ? 'parsed' : 'raw'));
  const [expanded, setExpanded] = useState(false);
  const [openRowIdx, setOpenRowIdx] = useState<number | null>(() => (hasParsed ? 0 : null));
  const [rowFormat, setRowFormat] = useState<'fields' | 'json'>('fields');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const prevParsedLenRef = useRef(parsedSamples.length);

  // Auto-switch to Parsed OCSF the moment the parser starts producing valid OCSF events.
  useEffect(() => {
    if (prevParsedLenRef.current === 0 && parsedSamples.length > 0) {
      setMode('parsed');
      setOpenRowIdx(0);
      setRowFormat('fields');
    } else if (parsedSamples.length === 0 && mode === 'parsed') {
      setMode('raw');
    }
    prevParsedLenRef.current = parsedSamples.length;
  }, [parsedSamples.length, mode]);

  if (rawSamples.length === 0 && parsedSamples.length === 0) {
    return null;
  }

  const effectiveMode: 'raw' | 'parsed' = hasParsed ? mode : 'raw';
  const activeCount = effectiveMode === 'parsed' ? parsedSamples.length : rawSamples.length;

  return (
    <div className="rounded-md border border-border bg-background/60 overflow-hidden" data-testid={testId}>
      <div className="flex items-center gap-2 px-2.5 h-7 border-b border-border/60 bg-card/40">
        <span className="font-mono text-[10px] uppercase tracking-[0.06em] text-muted-foreground">
          {effectiveMode === 'parsed' ? (
            <>
              Parsed <Term id="ocsf">OCSF</Term> ({parsedSamples.length} previewed)
            </>
          ) : (
            `Incoming logs (${rawSamples.length} sampled)`
          )}
        </span>

        {hasParsed && (
          <div
            className="inline-flex items-center rounded border border-border bg-background p-0.5 font-mono text-[10px]"
            role="tablist"
            aria-label="Sample view mode"
          >
            <button
              type="button"
              role="tab"
              aria-selected={effectiveMode === 'raw'}
              data-testid="sample-preview-tab-raw"
              onClick={() => setMode('raw')}
              className={cn(
                'px-1.5 py-0.5 rounded-sm transition-colors',
                effectiveMode === 'raw'
                  ? 'bg-accent text-foreground font-medium'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              Raw
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={effectiveMode === 'parsed'}
              data-testid="sample-preview-tab-parsed"
              onClick={() => setMode('parsed')}
              className={cn(
                'px-1.5 py-0.5 rounded-sm transition-colors',
                effectiveMode === 'parsed'
                  ? 'bg-emerald-500/15 text-emerald-400 font-medium'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              Parsed OCSF
            </button>
          </div>
        )}

        {effectiveMode === 'parsed' && sourceLabel && (
          <span
            data-testid="sample-preview-source-label"
            className="font-mono text-[10px] text-muted-foreground/80 truncate"
          >
            {sourceLabel}
          </span>
        )}

        <span className="flex-1" />

        {activeCount > 3 && (
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="inline-flex items-center gap-1 font-mono text-[10px] text-muted-foreground hover:text-foreground"
          >
            {expanded ? (
              <>
                Less <ChevronUp className="w-3 h-3" strokeWidth={1.5} />
              </>
            ) : (
              <>
                Show all {activeCount} <ChevronDown className="w-3 h-3" strokeWidth={1.5} />
              </>
            )}
          </button>
        )}
      </div>

      {effectiveMode === 'raw' ? (
        <div className="divide-y divide-border/50 max-h-40 overflow-auto scrollbar-thin">
          {(expanded ? rawSamples : rawSamples.slice(0, 3)).map((line, i) => (
            <div
              key={i}
              className="px-2.5 py-1 font-mono text-[10.5px] text-foreground/85 truncate"
              title={line}
            >
              {line}
            </div>
          ))}
        </div>
      ) : (
        <div className="divide-y divide-border/50 max-h-96 overflow-auto scrollbar-thin" data-testid="sample-preview-parsed-list">
          {(expanded ? parsedSamples : parsedSamples.slice(0, 3)).map((evt, i) => {
            const classUid = typeof evt.class_uid === 'number' ? evt.class_uid : null;
            const className = typeof evt.class_name === 'string' ? evt.class_name : 'OCSF Event';
            const severity = typeof evt.severity === 'string' ? evt.severity : null;
            const activity = typeof evt.activity_name === 'string' ? evt.activity_name : null;
            const timeLabel = formatParsedTime(evt.time);
            const highlights = extractHighlights(evt);
            const isOpen = openRowIdx === i;
            const categories = isOpen && rowFormat === 'fields' ? buildSearchStyleCategories(evt) : [];

            return (
              <div key={i} className="px-2.5 py-1.5 space-y-1">
                <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10.5px]">
                  <span className="px-1.5 py-0.25 rounded border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 text-[10px] tabular-nums">
                    {className}
                    {classUid !== null ? ` · ${classUid}` : ''}
                  </span>
                  {severity && (
                    <span className="px-1.5 py-0.25 rounded border border-border bg-card text-foreground/85 text-[10px]">
                      {severity}
                    </span>
                  )}
                  {activity && (
                    <span className="text-[10px] text-muted-foreground">{activity}</span>
                  )}
                  {timeLabel && (
                    <span className="text-[10px] text-muted-foreground tabular-nums">{timeLabel}</span>
                  )}
                  <span className="flex-1" />
                  <button
                    type="button"
                    onClick={() => setOpenRowIdx(isOpen ? null : i)}
                    className="inline-flex items-center gap-0.5 text-[10px] text-muted-foreground hover:text-foreground"
                  >
                    {isOpen ? 'Hide fields' : 'Fields'}
                    {isOpen ? (
                      <ChevronUp className="w-3 h-3" strokeWidth={1.5} />
                    ) : (
                      <ChevronDown className="w-3 h-3" strokeWidth={1.5} />
                    )}
                  </button>
                </div>

                {highlights.length > 0 && (
                  <div className="flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[10.5px] leading-snug">
                    {highlights.map((h) => {
                      const { namespace, leaf } = splitFieldKey(h.path);
                      return (
                        <span key={h.path} className="truncate max-w-full" title={`${h.path}=${h.value}`}>
                          {namespace && <span className="text-muted-foreground/60">{namespace}</span>}
                          <span className="text-muted-foreground">{leaf}=</span>
                          <span className="text-foreground/90">{h.value}</span>
                        </span>
                      );
                    })}
                  </div>
                )}

                {isOpen && (
                  <div
                    className="mt-1.5 pt-2 border-t border-border/50 space-y-2"
                    data-testid="sample-preview-search-fields"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[10px] text-muted-foreground">
                        Search event preview
                      </span>
                      <div className="inline-flex items-center rounded border border-border bg-background p-0.5 font-mono text-[10px]">
                        <button
                          type="button"
                          onClick={() => setRowFormat('fields')}
                          className={cn(
                            'px-1.5 py-0.25 rounded-sm transition-colors',
                            rowFormat === 'fields'
                              ? 'bg-accent text-foreground font-medium'
                              : 'text-muted-foreground hover:text-foreground',
                          )}
                        >
                          Fields
                        </button>
                        <button
                          type="button"
                          onClick={() => setRowFormat('json')}
                          className={cn(
                            'px-1.5 py-0.25 rounded-sm transition-colors',
                            rowFormat === 'json'
                              ? 'bg-accent text-foreground font-medium'
                              : 'text-muted-foreground hover:text-foreground',
                          )}
                        >
                          JSON
                        </button>
                      </div>
                    </div>

                    {rowFormat === 'fields' ? (
                      <div className="space-y-2 max-h-56 overflow-auto scrollbar-thin pr-1">
                        {categories.map((category) => (
                          <div key={category.label}>
                            <div className="py-0.5">
                              <span
                                className={cn(
                                  'text-[10px] font-semibold uppercase tracking-wider',
                                  category.color,
                                )}
                              >
                                {category.label}
                                <span className="text-muted-foreground ml-1">
                                  ({category.fields.length})
                                </span>
                              </span>
                            </div>
                            <div className="font-mono text-[10.5px]">
                              {category.fields.map(([k, v]) => {
                                const dv = formatFieldValue(v);
                                const copyId = `${i}:${k}`;
                                const { namespace, leaf } = splitFieldKey(k);
                                return (
                                  <div
                                    key={k}
                                    className="group/prow hover:bg-muted/20 py-0.5 flex flex-col gap-0.5 sm:flex-row sm:items-start sm:gap-3"
                                  >
                                    <div className="flex items-start gap-1 text-muted-foreground min-w-0 sm:w-52 sm:shrink-0">
                                      <span className="break-all leading-tight" title={k}>
                                        {namespace ? (
                                          <>
                                            <span className="opacity-50">{namespace}</span>
                                            {leaf}
                                          </>
                                        ) : (
                                          leaf
                                        )}
                                      </span>
                                      <button
                                        type="button"
                                        onClick={() => {
                                          void copyText(dv).then((ok) => {
                                            if (ok) {
                                              setCopiedKey(copyId);
                                              setTimeout(() => setCopiedKey(null), 1200);
                                            }
                                          });
                                        }}
                                        className="opacity-0 group-hover/prow:opacity-100 transition-opacity shrink-0 mt-px"
                                        title="Copy value"
                                      >
                                        {copiedKey === copyId ? (
                                          <Check className="w-3 h-3 text-emerald-400" strokeWidth={1.5} />
                                        ) : (
                                          <Copy className="w-3 h-3 text-muted-foreground hover:text-foreground" strokeWidth={1.5} />
                                        )}
                                      </button>
                                    </div>
                                    <div className="min-w-0 flex-1 break-all text-str leading-tight pl-2 sm:pl-0">
                                      {dv}
                                    </div>
                                  </div>
                                );
                              })}
                            </div>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <pre className="rounded border border-border/70 bg-card/60 p-2 font-mono text-[10px] text-foreground/90 overflow-x-auto max-h-56 whitespace-pre-wrap">
                        {JSON.stringify(evt, null, 2)}
                      </pre>
                    )}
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
