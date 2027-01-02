// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useRef, useState } from 'react';
import { ChevronRight, Filter, Layers, Star } from 'lucide-react';
import { cn } from '@/lib/utils';
import {
  readSchemaField,
  readSchemaFieldEntry,
  readSchemaFieldString,
  type SemanticField,
} from '@/lib/schema-fields';
import { api } from '@/lib/api';
import type {
  AssetEventsRequest,
  AssetEventsResponse,
  TimeRange,
} from '@/lib/api/types';
import { EventPayloadCache, eventPayloadKey } from './event-payload-cache';
import { formatUtcDateTimeFull, groupConsecutiveRepeats, parseAsUTC, streamEventUser } from './helpers';
import { isPrevalenceSentinelField } from '@/lib/prevalence-sentinels';
import { isIocField } from '@/lib/enrichment-fields';
import { FieldName } from '@/components/ui/field-label';
import { InputGroup } from '@/components/ui/input-group';
import { isInternalBookkeepingField } from '@/lib/vendor-fields';
import { useIsOcsfOptional } from '@/hooks/useSchemaFieldMap';
import { expandEventLeaves } from '../event-flatten';

const TYPE_COLORS: Record<string, { fg: string; bg: string }> = {
  NETWORK: { fg: 'oklch(72% 0.16 160)', bg: 'oklch(72% 0.16 160 / 0.12)' },
  PROCESS: { fg: 'oklch(72% 0.14 250)', bg: 'oklch(72% 0.14 250 / 0.12)' },
  AUTH_SUCCESS: { fg: 'oklch(72% 0.11 210)', bg: 'oklch(72% 0.11 210 / 0.12)' },
  AUTH_FAILURE: { fg: 'oklch(62% 0.18 28)', bg: 'oklch(62% 0.18 28 / 0.12)' },
  FILE: { fg: 'oklch(74% 0.12 55)', bg: 'oklch(74% 0.12 55 / 0.12)' },
  REGISTRY: { fg: 'oklch(68% 0.05 260)', bg: 'oklch(68% 0.05 260 / 0.12)' },
  DNS: { fg: 'oklch(72% 0.12 180)', bg: 'oklch(72% 0.12 180 / 0.12)' },
  IMAGE_LOAD: { fg: 'oklch(68% 0.14 295)', bg: 'oklch(68% 0.14 295 / 0.12)' },
  EVENT_LOG: { fg: 'oklch(70% 0.08 230)', bg: 'oklch(70% 0.08 230 / 0.12)' },
  SCHEDULED_JOB: { fg: 'oklch(72% 0.11 85)', bg: 'oklch(72% 0.11 85 / 0.12)' },
  SCRIPT: { fg: 'oklch(72% 0.14 330)', bg: 'oklch(72% 0.14 330 / 0.12)' },
  API: { fg: 'oklch(72% 0.13 200)', bg: 'oklch(72% 0.13 200 / 0.12)' },
  SYSTEM: { fg: 'oklch(70% 0.06 250)', bg: 'oklch(70% 0.06 250 / 0.12)' },
  EVENT: { fg: 'var(--muted-foreground)', bg: 'oklch(70% 0.01 260 / 0.12)' },
};

interface AssetStreamProps {
  identifierField: string;
  identifierValue: string;
  identities: Record<string, unknown>[];
  timeRange: TimeRange | undefined;
  /** Pre-computed events & pagination from an opt-in async deep_scan job (NAN-6510). */
  initialEvents?: Record<string, unknown>[] | null;
  initialPagination?: {
    total_count: number;
    offset: number;
    limit: number;
    has_more: boolean;
    facets?: AssetEventsResponse['facets'];
  } | null;
  preferInitial?: boolean;
}

interface StreamEvent {
  id: string;
  timestamp: string;
  source_type: string;
  event_kind: string;
  user?: string;
  summary: Record<string, unknown>;
  details: Record<string, unknown>;
}

const PAGE_SIZE = 50;

export function AssetStream({
  identifierField,
  identifierValue,
  identities,
  timeRange,
  initialEvents,
  initialPagination,
  preferInitial = false,
}: AssetStreamProps) {
  const [data, setData] = useState<AssetEventsResponse | null>(null);
  const [events, setEvents] = useState<StreamEvent[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [activeTypes, setActiveTypes] = useState<Set<string>>(new Set());
  const [activeSources, setActiveSources] = useState<Set<string>>(new Set());
  const [activeUsers, setActiveUsers] = useState<Set<string>>(new Set());
  const [interestingOnly, setInterestingOnly] = useState(false);
  const [groupRepeats, setGroupRepeats] = useState(false);
  const [filter, setFilter] = useState('');
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [pageError, setPageError] = useState<string | null>(null);
  const reqRef = useRef(0);
  const prevEntityRef = useRef<string | null>(null);
  // NAN-3077: one controller owns the current investigation's page requests;
  // a new entity / window (or unmount) aborts the superseded ones.
  const pageAbort = useRef<AbortController | null>(null);
  // NAN-3077: full-event expansions are cached per investigation and reset on
  // every entity / identity / window change.
  const payloadScope = JSON.stringify([identifierField, identifierValue, identities, timeRange?.start, timeRange?.end]);
  const [payloadState, setPayloadState] = useState<{ scope: string; cache: EventPayloadCache } | null>(null);
  const payloadCache = payloadState?.scope === payloadScope ? payloadState.cache : null;
  const hoverTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => {
    const cache = new EventPayloadCache();
    setPayloadState({ scope: payloadScope, cache });
    setExpanded(new Set());
    return () => { clearTimeout(hoverTimer.current); cache.dispose(); };
  }, [payloadScope]);
  // Deliberate hover / focus (200 ms) prefetches the full event, narrow window only.
  const prefetch = (event: StreamEvent) => {
    if (!payloadCache) return;
    clearTimeout(hoverTimer.current);
    hoverTimer.current = setTimeout(() => {
      void loadEventPayload(payloadCache, event.id, event.timestamp, event.source_type, false).catch(() => undefined);
    }, 200);
  };

  // Initial fetch. Deps are intentionally granular: keying on the full
  // `timeRange` object would re-fire on every parent render that allocates a
  // new {start, end} reference (see NAN-1054 — Search.tsx had this exact bug),
  // wiping the event list each pass. When the entity itself changes
  // (`identifierField`/`identifierValue`), clear prior events/facets immediately
  // so swapping hostnames in place never displays the previous host's stream.
  useEffect(() => {
    const entityKey = `${identifierField}\u0000${identifierValue}`;
    const entityChanged = prevEntityRef.current !== null && prevEntityRef.current !== entityKey;
    prevEntityRef.current = entityKey;
    if (entityChanged) {
      setData(null);
      setEvents([]);
      setActiveTypes(new Set());
      setActiveSources(new Set());
      setActiveUsers(new Set());
      setFilter('');
      setPageError(null);
      if (!timeRange) {
        setLoading(false);
        setLoadingMore(false);
      }
    }
    if (!timeRange) return;
    pageAbort.current?.abort();
    const controller = new AbortController();
    pageAbort.current = controller;
    const signal = controller.signal;
    const myReq = ++reqRef.current;

    // NAN-6510: hydrate page 0 directly from an async `deep_scan` job's lifted
    // events & facets instead of overwriting them via the interactively capped
    // `/api/search/asset-events` route.
    if (preferInitial && Array.isArray(initialEvents) && initialPagination) {
      setLoading(false);
      setLoadingMore(false);
      setPageError(null);
      setData({
        events: initialEvents as unknown as AssetEventsResponse['events'],
        total_count: initialPagination.total_count,
        offset: initialPagination.offset ?? 0,
        limit: initialPagination.limit ?? PAGE_SIZE,
        has_more: Boolean(initialPagination.has_more),
        facets: initialPagination.facets ?? { source_type: [], event_kind: [], user: [] },
      });
      setEvents(initialEvents.map(normalizeEvent));
      return () => { controller.abort(); if (reqRef.current === myReq) ++reqRef.current; };
    }

    setLoading(true);
    setLoadingMore(false);
    setPageError(null);

    const req: AssetEventsRequest = {
      identifier_field: identifierField,
      identifier_value: identifierValue,
      identities,
      time_range: timeRange,
      offset: 0,
      limit: PAGE_SIZE,
    };
    api
      .getAssetEvents(req, { signal })
      .then((resp) => {
        if (myReq !== reqRef.current) return;
        setData(resp);
        setEvents(resp.events.map(normalizeEvent));
      })
      .catch((error) => {
        if (myReq !== reqRef.current || signal.aborted) return;
        setPageError(error instanceof Error ? error.message : String(error));
      })
      .finally(() => {
        if (myReq !== reqRef.current) return;
        setLoading(false);
      });
    return () => { controller.abort(); if (reqRef.current === myReq) ++reqRef.current; };
  }, [identifierField, identifierValue, identities, timeRange?.start, timeRange?.end, preferInitial, initialEvents, initialPagination]);

  const loadMore = async () => {
    if (!data || !data.has_more || !timeRange || loadingMore) return;
    const myReq = reqRef.current;
    const signal = pageAbort.current?.signal;
    if (!signal || signal.aborted) return;
    setLoadingMore(true);
    try {
      const req: AssetEventsRequest = {
        identifier_field: identifierField,
        identifier_value: identifierValue,
        identities,
        time_range: timeRange,
        offset: events.length,
        limit: PAGE_SIZE,
      };
      const resp = await api.getAssetEvents(req, { signal });
      if (myReq !== reqRef.current || signal.aborted) return;
      setEvents((prev) => [...prev, ...resp.events.map(normalizeEvent)]);
      setData((prev) => {
        if (!preferInitial || !prev) return resp;
        // NAN-6510: `/api/search/asset-events` continuation pages stay capped
        // at interactive bounds; preserve the lifted deep-scan total_count and
        // facets from the embedded hydration payload.
        return {
          ...resp,
          total_count: Math.max(prev.total_count, resp.total_count),
          facets: prev.facets,
        };
      });
    } catch (error) {
      if (myReq === reqRef.current && !signal.aborted) setPageError(error instanceof Error ? error.message : String(error));
    } finally {
      if (myReq === reqRef.current) setLoadingMore(false);
    }
  };

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return events.filter((e) => {
      if (activeTypes.size > 0 && !activeTypes.has(e.event_kind)) return false;
      if (activeSources.size > 0 && !activeSources.has(e.source_type)) return false;
      // NAN-6140: a user filter keeps only events OF those users; an event
      // with no user does not match it.
      if (activeUsers.size > 0 && (!e.user || !activeUsers.has(e.user))) return false;
      if (interestingOnly && e.event_kind !== 'AUTH_FAILURE' && e.event_kind !== 'PROCESS') {
        // crude proxy for "interesting" — backend doesn't flag them today
        return false;
      }
      if (q) {
        const haystack = JSON.stringify(e).toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [events, activeTypes, activeSources, activeUsers, interestingOnly, filter]);

  // NAN-6140: Group collapses runs of consecutive identical events (same
  // kind + summary) into one row with a ×N count.
  const rows = useMemo(
    () =>
      groupRepeats
        ? groupConsecutiveRepeats(filtered, (e) => `${e.event_kind}\u0000${e.source_type}\u0000${summarize(e)}`)
        : filtered.map((item) => ({ item, count: 1 })),
    [filtered, groupRepeats],
  );

  const typeCounts = useMemo(() => countBy(events, (e) => e.event_kind), [events]);
  const sourceCounts = useMemo(() => countBy(events, (e) => e.source_type), [events]);
  const userCounts = useMemo(
    () => countBy(events.filter((e) => e.user), (e) => e.user ?? ''),
    [events]
  );

  const toggle = (set: Set<string>, setSet: (s: Set<string>) => void, val: string) => {
    const next = new Set(set);
    if (next.has(val)) next.delete(val);
    else next.add(val);
    setSet(next);
  };

  const toggleExpanded = (id: string) => {
    const next = new Set(expanded);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setExpanded(next);
  };

  const totalAvailable = data?.total_count ?? events.length;

  return (
    <div className="bg-card border border-border rounded-lg overflow-hidden">
      <div className="px-4 py-2.5 border-b border-border flex items-center gap-2 flex-wrap">
        <Layers className="w-[13px] h-[13px] text-muted-foreground/70" />
        <span className="text-[10.5px] font-mono uppercase tracking-[0.12em] text-foreground font-semibold">
          Asset stream
        </span>
        <span className="text-[10.5px] font-mono text-muted-foreground/70">
          ({events.length} of {totalAvailable} loaded)
        </span>
        <span className="flex-1" />
        <button
          onClick={() => setInterestingOnly((v) => !v)}
          className={cn(
            'inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[10px] font-mono transition-colors',
            interestingOnly
              ? 'border-primary/40 bg-primary/10 text-primary'
              : 'border-border text-muted-foreground hover:text-foreground hover:bg-foreground/5'
          )}
        >
          <Star className="w-[10px] h-[10px]" />
          Interesting
        </button>
        <button
          onClick={() => setGroupRepeats((v) => !v)}
          aria-pressed={groupRepeats}
          title="Collapse consecutive identical events into one row"
          className={cn(
            'inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[10px] font-mono transition-colors',
            groupRepeats
              ? 'border-primary/40 bg-primary/10 text-primary'
              : 'border-border text-muted-foreground hover:text-foreground hover:bg-foreground/5'
          )}
        >
          <Layers className="w-[10px] h-[10px]" />
          Group
        </button>
      </div>

      {pageError && (
        <div role="alert" className="px-4 py-2 border-b border-border text-[10.5px] font-mono text-destructive">
          Event stream failed: {pageError}
        </div>
      )}

      <div className="px-4 py-3 border-b border-border space-y-2">
        <ChipRow label="TYPE">
          {[...typeCounts.entries()].map(([t, c]) => (
            <TypeChip
              key={t}
              label={t}
              count={c}
              active={activeTypes.size === 0 || activeTypes.has(t)}
              onClick={() => toggle(activeTypes, setActiveTypes, t)}
            />
          ))}
        </ChipRow>
        {sourceCounts.size > 0 && (
          <ChipRow label="SOURCE">
            {[...sourceCounts.entries()].map(([s, c]) => (
              <SimpleChip
                key={s}
                label={s}
                count={c}
                active={activeSources.size === 0 || activeSources.has(s)}
                onClick={() => toggle(activeSources, setActiveSources, s)}
              />
            ))}
          </ChipRow>
        )}
        {userCounts.size > 0 && (
          <ChipRow label="USER">
            {[...userCounts.entries()].slice(0, 12).map(([u, c]) => (
              <SimpleChip
                key={u}
                label={u}
                count={c}
                active={activeUsers.size === 0 || activeUsers.has(u)}
                onClick={() => toggle(activeUsers, setActiveUsers, u)}
              />
            ))}
          </ChipRow>
        )}
        <InputGroup icon={Filter} size="sm">
          <input
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter loaded events…"
            className="w-full h-7 pr-3 text-[11.5px] font-mono bg-muted/40 border border-border rounded-md placeholder:text-muted-foreground/60 focus:outline-none focus:border-primary/40 focus:bg-card"
          />
        </InputGroup>
      </div>

      {loading ? (
        <div className="px-4 py-8 text-center text-[11.5px] text-muted-foreground/70 font-mono">
          Loading events…
        </div>
      ) : filtered.length === 0 ? (
        <div className="px-4 py-8 text-center text-[11.5px] text-muted-foreground/70 font-mono">
          No events match current filters
        </div>
      ) : (
        <ul className="divide-y divide-border">
          {rows.map(({ item: e, count: repeat }) => (
            <li key={e.id} className="px-4 py-2">
              <button
                onClick={() => toggleExpanded(e.id)}
                onMouseEnter={() => prefetch(e)}
                onFocus={() => prefetch(e)}
                onMouseLeave={() => clearTimeout(hoverTimer.current)}
                onBlur={() => clearTimeout(hoverTimer.current)}
                className="flex items-start gap-2 w-full text-left hover:bg-foreground/3 rounded py-1 -mx-2 px-2"
              >
                <ChevronRight
                  className={cn(
                    'w-3 h-3 mt-1 text-muted-foreground/70 transition-transform shrink-0',
                    expanded.has(e.id) && 'rotate-90'
                  )}
                />
                <span className="text-[10.5px] font-mono tabular-nums text-muted-foreground/70 w-[150px] shrink-0 mt-0.5">
                  {formatUtcDateTimeFull(e.timestamp)}
                </span>
                <TypeBadge type={e.event_kind} />
                <span className="text-muted-foreground/70 text-[11px] font-mono shrink-0 mt-0.5">
                  |
                </span>
                <span className="text-[11.5px] font-mono text-foreground/90 truncate flex-1 mt-0.5">
                  {summarize(e)}
                </span>
                {repeat > 1 && (
                  <span
                    className="text-[10.5px] font-mono tabular-nums text-muted-foreground shrink-0 mt-0.5"
                    title={`${repeat} identical events in a row`}
                  >
                    ×{repeat}
                  </span>
                )}
              </button>
              {expanded.has(e.id) && payloadCache && (
                <EventDetail
                  cache={payloadCache}
                  id={e.id}
                  timestamp={e.timestamp}
                  sourceType={e.source_type}
                  details={e.details}
                />
              )}
            </li>
          ))}
        </ul>
      )}

      {data?.has_more && (
        <div className="px-4 py-3 border-t border-border">
          <button
            onClick={loadMore}
            disabled={loadingMore}
            className="text-[11.5px] font-mono text-primary hover:text-primary/80 disabled:opacity-50"
          >
            {loadingMore ? 'Loading…' : `Load ${PAGE_SIZE} more →`}
          </button>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function ChipRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-2">
      <span className="text-[10px] font-mono uppercase tracking-[0.08em] text-muted-foreground/70 w-[54px] pt-1 shrink-0">
        {label}
      </span>
      <div className="flex flex-wrap gap-1 flex-1">{children}</div>
    </div>
  );
}

function TypeBadge({ type }: { type: string }) {
  const tone = TYPE_COLORS[type] ?? TYPE_COLORS.EVENT;
  return (
    <span
      className="inline-flex items-center gap-1 rounded-sm px-1.5 h-[18px] text-[10.5px] font-mono font-semibold tracking-[0.04em] whitespace-nowrap shrink-0 mt-0.5"
      style={{ background: tone.bg, color: tone.fg }}
    >
      {type}
    </span>
  );
}

function TypeChip({
  label,
  count,
  active,
  onClick,
}: {
  label: string;
  count: number;
  active: boolean;
  onClick: () => void;
}) {
  const tone = TYPE_COLORS[label] ?? TYPE_COLORS.EVENT;
  return (
    <button
      onClick={onClick}
      className={cn(
        'inline-flex items-center gap-1 rounded-sm px-2 h-[22px] text-[11px] font-mono font-semibold transition-all whitespace-nowrap border',
        active
          ? 'border-transparent'
          : 'border-border bg-transparent text-muted-foreground hover:text-foreground hover:bg-foreground/5 line-through decoration-muted-foreground/50'
      )}
      style={
        active
          ? {
              background: tone.bg,
              color: tone.fg,
              borderColor: `${tone.fg}33`,
            }
          : undefined
      }
    >
      {label}
      <span className={cn('opacity-70 tabular-nums', active ? '' : 'opacity-50')}>({count})</span>
    </button>
  );
}

function SimpleChip({
  label,
  count,
  active,
  onClick,
}: {
  label: string;
  count: number;
  active: boolean;
  onClick: () => void;
}) {
  return (
    <button
      onClick={onClick}
      className={cn(
        'inline-flex items-center gap-1 rounded-sm px-2 h-[22px] text-[11px] font-mono transition-all whitespace-nowrap border',
        active
          ? 'border-border bg-foreground/5 text-foreground'
          : 'border-border bg-transparent text-muted-foreground hover:text-foreground hover:bg-foreground/5 line-through decoration-muted-foreground/50'
      )}
    >
      {label}
      <span className="opacity-70 tabular-nums">({count})</span>
    </button>
  );
}

/**
 * Full event for an expanded row, through the investigation's payload cache.
 * A 2-second window around the event timestamp keeps the lookup pinned to a
 * single ClickHouse partition; NAN-1032: source_type lets the
 * (source_type, timestamp, ...) PK do a tight range read. Only a deliberate
 * expansion (`allowFallback`) retries a narrow miss without a time bound —
 * speculative prefetch never launches an unbounded lookup.
 */
async function loadEventPayload(cache: EventPayloadCache, id: string, timestamp: string, sourceType: string | undefined, allowFallback: boolean) {
  const ts = parseAsUTC(timestamp);
  const narrow = ts && !Number.isNaN(ts.getTime()) ? {
    start: new Date(ts.getTime() - 1000).toISOString(),
    end: new Date(ts.getTime() + 1000).toISOString(),
  } : undefined;
  if (!narrow && !allowFallback) return null;
  const key = eventPayloadKey(id, timestamp, sourceType ?? '');
  const event = await cache.load(key, async (signal) => (await api.fetchLog(id, narrow, sourceType, signal)).event, !allowFallback);
  // Expansion can join a speculative request, then deliberately retry its miss.
  if (!event && narrow && allowFallback) {
    return cache.load(key, async (signal) => (await api.fetchLog(id, undefined, sourceType, signal)).event);
  }
  return event;
}

function EventDetail({
  cache,
  id,
  timestamp,
  sourceType: rowSourceType,
  details,
}: {
  cache: EventPayloadCache;
  id: string;
  timestamp: string;
  sourceType?: string;
  details: Record<string, unknown>;
}) {
  // Asset stream lists carry a slim ~45-column subset for payload reasons.
  // On expand we show the full event (~130 cols incl. ext fields like
  // threat_score, tls_intercepted, etc.); re-expanding reads the cache.
  const isOcsf = useIsOcsfOptional();
  const sourceType = rowSourceType && rowSourceType !== 'unknown'
    ? rowSourceType
    : (details?.source_type as string | undefined);
  const key = eventPayloadKey(id, timestamp, sourceType ?? '');
  const [fullLog, setFullLog] = useState<Record<string, unknown> | null>(() => cache.peek(key));
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    setFullLog(cache.peek(key));
    setLoading(true);
    setError(null);
    void loadEventPayload(cache, id, timestamp, sourceType, true).then((value) => {
      if (current && value) setFullLog(value);
    }).catch((e) => {
      if (current) setError(e instanceof Error ? e.message : 'Failed to load full event');
    }).finally(() => { if (current) setLoading(false); });
    return () => { current = false; };
  }, [cache, key, id, timestamp, sourceType]);

  const source = fullLog ?? details;
  const entries = useMemo(() => {
    const keepEntry = (k: string, v: unknown): boolean => {
      if (v === '' || v === null || v === undefined || v === 0) return false;
      // Hide prevalence sentinel values (9999 = common, 65535 = N/A). Neither is
      // meaningful in the stream. See lib/prevalence-sentinels.
      if (isPrevalenceSentinelField(k, v)) return false;
      // Hide internal/marker fields the slim payload sometimes carries.
      if (k === 'event_kind' || k === 'summary' || k === 'time_dt' || isInternalBookkeepingField(k)) return false;
      return true;
    };

    const existing = new Set<string>();
    const merged: [string, unknown][] = [];

    for (const [k, v] of Object.entries(source)) {
      if (k === 'event' || k === 'unmapped') continue;
      if (!keepEntry(k, v)) continue;
      existing.add(k);
      merged.push([k, v]);
    }

    // Unpack nested OCSF `event` object (returned by nanostore's lossless
    // fetch_log_by_id as well as ClickHouse's `event` column) into clean
    // dotted OCSF leaves without duplicating top-level keys.
    const rawEvent = source.event;
    let eventObj: Record<string, unknown> | null = null;
    if (rawEvent && typeof rawEvent === 'object' && !Array.isArray(rawEvent)) {
      eventObj = rawEvent as Record<string, unknown>;
    } else if (typeof rawEvent === 'string' && rawEvent.trim().startsWith('{')) {
      try {
        const parsed = JSON.parse(rawEvent);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          eventObj = parsed as Record<string, unknown>;
        }
      } catch {
        // Ignore unparseable raw string
      }
    }
    if (eventObj) {
      for (const [k, v] of expandEventLeaves(eventObj, existing)) {
        if (!keepEntry(k, v)) continue;
        existing.add(k);
        merged.push([k, v]);
      }
    }

    // Unpack top-level `unmapped` map as `unmapped.<key>` dotted leaves.
    const rawUnmapped = source.unmapped;
    if (rawUnmapped && typeof rawUnmapped === 'object' && !Array.isArray(rawUnmapped)) {
      for (const [k, v] of expandEventLeaves({ unmapped: rawUnmapped }, existing)) {
        if (!keepEntry(k, v)) continue;
        existing.add(k);
        merged.push([k, v]);
      }
    }

    // Sort parsed OCSF fields cleanly alphabetically, keeping `raw_data` at the bottom.
    merged.sort(([a], [b]) => {
      if (a === 'raw_data' && b !== 'raw_data') return 1;
      if (b === 'raw_data' && a !== 'raw_data') return -1;
      return a.localeCompare(b);
    });
    return merged;
  }, [source]);

  return (
    <div className="mt-2 ml-[100px] pl-3 border-l border-border/70 space-y-0.5">
      {loading && !fullLog && (
        <div className="text-[10.5px] font-mono text-muted-foreground/70 italic">
          Loading full event…
        </div>
      )}
      {error && (
        <div className="text-[10.5px] font-mono text-destructive/80">
          Couldn't load full event ({error}). Showing cached fields only.
        </div>
      )}
      {entries.map(([k, v]) => {
        // Match regular search results' k/v color treatment: muted key,
        // teal `text-str` value, with IOC (red) / risk (orange) overrides
        // for the same fields SearchResults flags. Keeps visual language
        // consistent across the two surfaces.
        const valueClass = isIocField(k)
          ? 'text-red-400'
          : k === 'risk_score' || k === 'risk_entity' || k === 'risk_factors'
            ? 'text-orange-400'
            : 'text-str';
        return (
          // NAN-1324: left-align the label with a min-width (not fixed `w-[170px]
          // text-right`). OCSF dotted names range from `id` to
          // `actor.process.file.hashes.sha256` — right-aligning that spread left a
          // ragged left gutter, and long names overran the fixed box into the value.
          // Left-align + min-width keeps short labels' values aligned while letting
          // long labels take the room they need before the value.
          <div key={k} className="text-[11px] font-mono flex gap-3">
            <FieldName
              name={k}
              isOcsf={isOcsf}
              suffix=":"
              className="text-muted-foreground shrink-0 whitespace-nowrap min-w-[150px]"
            />
            <span className={`${valueClass} break-all min-w-0`}>
              {typeof v === 'string' ? v : JSON.stringify(v)}
            </span>
          </div>
        );
      })}
    </div>
  );
}

function normalizeEvent(raw: Record<string, unknown>): StreamEvent {
  const details =
    typeof raw.details === 'object' && raw.details !== null
      ? (raw.details as Record<string, unknown>)
      : raw;
  const summary =
    typeof raw.summary === 'object' && raw.summary !== null
      ? (raw.summary as Record<string, unknown>)
      : {};
  // Prefer the server-computed event_kind (asset-events now attaches it via the
  // shared classifier). Older payloads and non-asset callers fall through to
  // the local heuristic as a safety net.
  const eventKind =
    (raw.event_kind as string) ||
    (details.event_kind as string) ||
    classifyEventType(details) ||
    'EVENT';
  return {
    id: (raw.id as string) ?? `event-${Math.random().toString(36).slice(2, 10)}`,
    timestamp: (raw.timestamp as string) ?? (details.timestamp as string) ?? '',
    source_type:
      (raw.source_type as string) ?? (details.source_type as string) ?? 'unknown',
    event_kind: eventKind,
    // The user that drives the USER facet/filter. UDM keys this `user`; OCSF
    // keys the row by its native column (`user.name`, or `actor.user.name` on
    // actor-class events), so check those too (NAN-1303 — asset stream is
    // native-OCSF under OCSF).
    // NAN-6140: OCSF columns first (`actor.user.name` / `user.name` / email /
    // uid), the legacy flat `user` key last.
    user: streamEventUser(details),
    summary,
    details,
  };
}

/**
 * Fallback event-type classifier.
 *
 * The server-side classifier in `search::classification::EVENT_KIND_SQL` is the
 * source of truth and is attached to asset-events responses as `event_kind`.
 * This function only runs when that column is absent — e.g. legacy payloads or
 * manual callers. Keep the predicate shape aligned with the server rules.
 */
function classifyEventType(fields: Record<string, unknown>): string {
  const sourceType = String(fields.source_type ?? '').toLowerCase();
  const eventType = String(fields.event_type ?? '').toLowerCase();
  const authResult = String(fields.auth_result ?? '').toLowerCase();
  const fileAction = String(fields.file_action ?? '').toLowerCase();
  const category = String(fields.category ?? '').toLowerCase();
  // Entity columns resolve through the profile-aware field map (NAN-4903), so
  // the fallback also classifies OCSF-keyed rows.
  const processName = readSchemaFieldString(fields, 'processName').toLowerCase();
  const query = readSchemaFieldString(fields, 'dnsQuery');
  const srcPort = Number(readSchemaField(fields, 'srcPort') ?? 0);
  const destPort = Number(readSchemaField(fields, 'destPort') ?? 0);
  const destIp = readSchemaFieldString(fields, 'destIp');

  // Findings are logged as `findings`; `signal` is the legacy name (NAN-5312).
  if (sourceType === 'findings' || sourceType === 'signal' || sourceType.includes('alert')) return 'ALERT';

  if (
    sourceType.includes('dhcp') ||
    eventType.includes('dhcp') ||
    eventType === 'network_info' ||
    eventType === 'networkinfo' ||
    eventType.includes('network_adapter')
  ) {
    return 'DHCP';
  }

  if (
    (sourceType.includes('dns') || query || srcPort === 53 || destPort === 53) &&
    !sourceType.includes('dhcp')
  ) {
    return 'DNS';
  }

  const isAuthCategory =
    category === 'authentication' ||
    category === 'authorization' ||
    category === 'account_management' ||
    category === 'credential_access';
  if (
    authResult ||
    sourceType.includes('auth') ||
    eventType.includes('login') ||
    eventType.includes('logon') ||
    isAuthCategory
  ) {
    if (authResult.includes('fail') || eventType.includes('fail')) return 'AUTH_FAILURE';
    return 'AUTH_SUCCESS';
  }

  if (eventType === 'image_load' || eventType === 'imageload') return 'IMAGE_LOAD';
  if (eventType.includes('registry') || category === 'registry') return 'REGISTRY';
  if (eventType.includes('pipe') || category === 'pipe') return 'PIPE';

  if (
    eventType.includes('connection') ||
    sourceType.includes('firewall') ||
    sourceType.includes('proxy') ||
    category === 'network' ||
    category === 'firewall'
  ) {
    return 'NETWORK';
  }

  if (processName || eventType.includes('process') || eventType.includes('exec')) return 'PROCESS';
  if (fileAction || eventType.includes('file') || category === 'file_access' || category === 'object_access') return 'FILE';
  if (destIp) return 'NETWORK';
  return 'EVENT';
}

function summarize(e: StreamEvent): string {
  const s = e.summary;
  const parts: string[] = [];
  for (const [k, v] of Object.entries(s)) {
    if (v === '' || v === null || v === undefined) continue;
    parts.push(`${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`);
    if (parts.length >= 4) break;
  }
  if (parts.length) return parts.join(' ');
  // Fallback to a few key details fields. NAN-1324/1326: under OCSF the row is keyed
  // by native columns (`process.name`, `dst_endpoint.hostname`, …). `readSchemaFieldEntry`
  // resolves each concept to the ACTUAL key it lives under + value, so the summary
  // shows the schema-NATIVE name (`process.name=…` under OCSF, `process_name=…` under
  // UDM — byte-identical) and stays consistent with the native-keyed detail. It also
  // treats `"-"` as empty, so a Sysmon `dst_endpoint.hostname = "-"` falls through to
  // the IP instead of rendering `dest_host=-`. NAN-4903: concepts resolve through
  // the profile-aware field map. Do not fall back to `event_kind` (already shown in
  // the row's kind pill); check `api.operation`, `message`, then `log_name` instead.
  const d = e.details;
  const concepts: SemanticField[] = ['destHost', 'destIp', 'processName', 'commandLine', 'filePath', 'dnsQuery'];
  for (const k of [...concepts, 'api.operation', 'message', 'log_name'] as const) {
    if (k === 'api.operation' || k === 'message' || k === 'log_name') {
      const v = d[k];
      if (typeof v === 'string') {
        const trimmed = v.trim();
        if (trimmed !== '' && trimmed !== '-') {
          return `${k}=${trimmed.slice(0, 120)}`;
        }
      } else if (v !== null && v !== undefined) {
        return `${k}=${String(v).slice(0, 120)}`;
      }
      continue;
    }
    const entry = readSchemaFieldEntry(d, k);
    if (entry) {
      return `${entry.key}=${String(entry.value).slice(0, 120)}`;
    }
  }
  return '';
}

function countBy<T>(arr: T[], key: (t: T) => string): Map<string, number> {
  const out = new Map<string, number>();
  for (const item of arr) {
    const k = key(item);
    if (!k) continue;
    out.set(k, (out.get(k) ?? 0) + 1);
  }
  return new Map([...out.entries()].sort((a, b) => b[1] - a[1]));
}

