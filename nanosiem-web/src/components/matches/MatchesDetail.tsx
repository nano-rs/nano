// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-483 — detail pane for the Matches tab.
// Ports design-ref/shadcn/matches-detail.jsx. Evidence (events + entity
// context) leads; the parsed rule conditions follow, collapsed when long.

import { Term } from '@/components/ui/term';
import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowRight, ArrowUpRight, Check, ChevronDown, ChevronRight, History, ListFilter, Search, FileText,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import {
  absTime, extractAction, extractEventTime, eventEntityLabel, entityNoun, eventWindowLabel, relTime, topActions,
  meanTimeToDetect, DISPOSITION_LABELS, type MatchDispositionValue, type MatchView,
} from './helpers';
import { Tooltip, TooltipTrigger, TooltipContent, TooltipProvider } from '@/components/ui/tooltip';
import { LatencyPill } from './LatencyPill';
import { EventViewer } from './EventViewer';
import {
  useIdentityUserLookup, useMarkMatchReviewed, useRulePredicates, useSetMatchDisposition, useUnmarkMatchReviewed,
} from '@/hooks/use-api';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import type { DetectionMatch, Predicate, RulePredicatesResponse } from '@/lib/api/types';
import type { MatchEntity } from './helpers';
import { isUnresolvedEntity } from './search-query';
import { entitySearchQuery, isIdentityType } from './entity-query';

// Lightweight hook — fires one /api/search call per entity for the entity
// activity card. Returns `null` while loading so the cell can show a `—`
// placeholder. Cancels in-flight requests on entity change.
function useEntityActivity7d(entity: MatchEntity | null): {
  count: number | null;
  loading: boolean;
} {
  const [count, setCount] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  // NAN-4903: no query until the tenant's schema profile is known (the card
  // stays empty / loading rather than counting a guessed schema's columns).
  const { profile, ready } = useSchemaFieldMap();
  const queryStr = useMemo(
    () => (entity && ready ? entitySearchQuery(entity, profile) : null),
    [entity, profile, ready],
  );
  useEffect(() => {
    if (!queryStr) {
      setCount(null);
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    const end = new Date();
    const start = new Date(end.getTime() - 7 * 24 * 60 * 60 * 1000);
    api
      .search({
        query: queryStr,
        time_range: { start: start.toISOString(), end: end.toISOString() },
        limit: 1,
        skip_field_stats: true,
        // This card shows only a total count — no time-bucketed histogram — so
        // skip the histogram companion (its GROUP BY forces a full 7-day scan).
        skip_histogram: true,
        table_view: true,
      })
      .then((res) => {
        if (cancelled) return;
        setCount(typeof res.total_count === 'number' ? res.total_count : (res.results?.length ?? 0));
      })
      .catch(() => {
        if (!cancelled) setCount(null);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [queryStr]);
  return { count, loading };
}

// Recent activity hook — top 10 most-recent events matching the entity over
// the last 7 days. Backs the "Recent activity for this entity" card.
function useEntityRecentActivity(entity: MatchEntity | null): {
  events: Array<Record<string, unknown>>;
  loading: boolean;
  query: string | null;
} {
  const [events, setEvents] = useState<Array<Record<string, unknown>>>([]);
  const [loading, setLoading] = useState(false);
  // NAN-4903: no query until the tenant's schema profile is known (the card
  // stays empty / loading rather than counting a guessed schema's columns).
  const { profile, ready } = useSchemaFieldMap();
  const queryStr = useMemo(
    () => (entity && ready ? entitySearchQuery(entity, profile) : null),
    [entity, profile, ready],
  );
  useEffect(() => {
    if (!queryStr) {
      setEvents([]);
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    const end = new Date();
    const start = new Date(end.getTime() - 7 * 24 * 60 * 60 * 1000);
    api
      .search({
        query: `${queryStr} | sort -timestamp | head 10`,
        time_range: { start: start.toISOString(), end: end.toISOString() },
        limit: 10,
        skip_field_stats: true,
        // Top-10 list only — no histogram rendered, so skip the histogram
        // companion (its GROUP BY forces a full 7-day scan).
        skip_histogram: true,
        // No `table_view`: the row label reads OCSF `api.operation`,
        // `activity_name`, `metadata.log_source`, … which it prunes away.
      })
      .then((res) => {
        if (cancelled) return;
        setEvents(Array.isArray(res.results) ? res.results : []);
      })
      .catch(() => {
        if (!cancelled) setEvents([]);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [queryStr]);
  return { events, loading, query: queryStr };
}

// Severity dot — colors mirror SEV_META in helpers but compact (no label).
function SeverityDot({ severity }: { severity?: string }) {
  const s = (severity || '').toLowerCase();
  const color =
    s === 'critical' ? 'oklch(62% 0.22 18)'
      : s === 'high' ? 'oklch(72% 0.18 28)'
      : s === 'medium' ? 'oklch(78% 0.15 70)'
      : s === 'low' ? 'oklch(82% 0.10 220)'
      : 'oklch(72% 0.04 250)';
  return <span className="w-[5px] h-[5px] rounded-full shrink-0" style={{ background: color }} />;
}

// Recent activity card — top 10 most-recent /api/search hits matching the
// entity over the last 7 days. Each row is timestamp + action + severity dot,
// 24px tall to match the density cookbook; a row opens Search on the entity
// around that event.
const RECENT_PIVOT_PAD_MS = 5 * 60_000;

function recentRowLabel(e: Record<string, unknown>): string {
  const action = extractAction(e);
  if (action) return action;
  const src = e['metadata.log_source'] ?? (e.metadata as Record<string, unknown> | undefined)?.log_source ?? e.source_type;
  return typeof src === 'string' && src.trim() ? src : 'event';
}

function RecentActivityCard({ view }: { view: MatchView }) {
  const navigate = useNavigate();
  const unresolved = isUnresolvedEntity(view.entity);
  const { events, loading, query } = useEntityRecentActivity(unresolved ? null : view.entity);
  const openAt = (t: Date | undefined) => {
    if (!query) return;
    const params = new URLSearchParams({ q: query });
    if (t) {
      params.set('start', new Date(t.getTime() - RECENT_PIVOT_PAD_MS).toISOString());
      params.set('end', new Date(t.getTime() + RECENT_PIVOT_PAD_MS).toISOString());
    }
    navigate(`/search#${params.toString()}`);
  };
  return (
    <div className="rounded-md border border-border/70 overflow-hidden bg-card">
      <div className="px-2.5 py-1.5 border-b border-border/60 flex items-center gap-2">
        <span className="font-mono text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground font-semibold">
          Recent activity for this entity
        </span>
        {events.length > 0 && (
          <span className="ml-auto font-mono text-[10px] text-muted-foreground">
            top {events.length} · 7d
          </span>
        )}
      </div>
      {unresolved ? (
        <div className="p-2 text-[10.5px] text-muted-foreground leading-[1.5]">
          No entity to query recent activity for.
        </div>
      ) : loading && events.length === 0 ? (
        <div className="p-2 text-[10.5px] text-muted-foreground/70 leading-[1.5]">
          Loading recent activity…
        </div>
      ) : events.length === 0 ? (
        <div className="p-2 text-[10.5px] text-muted-foreground leading-[1.5]">
          No recent events for this entity in the last 7 days.
        </div>
      ) : (
        <ul className="p-1 flex flex-col">
          {events.map((e, i) => {
            const t = extractEventTime(e);
            const action = recentRowLabel(e);
            const sev = typeof e['severity'] === 'string' ? (e['severity'] as string) : undefined;
            const id = typeof e['id'] === 'string' ? (e['id'] as string) : `re_${i}`;
            return (
              <li key={id}>
                <button
                  type="button"
                  onClick={() => openAt(t)}
                  className="w-full h-6 flex items-center gap-2 px-1.5 rounded text-left hover:bg-foreground/5"
                  title={t ? `${t.toISOString().replace('T', ' ').slice(0, 19)} UTC · open in search` : 'Open in search'}
                >
                  <SeverityDot severity={sev} />
                  <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums shrink-0 w-[56px]">
                    {t ? relTime(t) : '—'}
                  </span>
                  <span className="font-mono text-[11px] text-foreground truncate">{action}</span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

function Chip({
  tone = 'neutral',
  children,
  icon,
}: {
  tone?: 'neutral' | 'warn' | 'bad' | 'good' | 'brand';
  children: React.ReactNode;
  icon?: React.ReactNode;
}) {
  const tones: Record<string, { bg: string; fg: string }> = {
    neutral: { bg: 'color-mix(in srgb, var(--foreground) 7%, transparent)', fg: 'var(--foreground)' },
    warn: { bg: 'color-mix(in srgb, var(--warning) 15%, transparent)', fg: 'var(--warning)' },
    bad: { bg: 'color-mix(in srgb, var(--destructive) 15%, transparent)', fg: 'var(--destructive)' },
    good: { bg: 'color-mix(in srgb, var(--success) 15%, transparent)', fg: 'var(--success)' },
    brand: { bg: 'color-mix(in srgb, var(--primary) 14%, transparent)', fg: 'var(--primary)' },
  };
  const t = tones[tone];
  return (
    <span
      className="inline-flex items-center gap-1 h-[18px] px-1.5 rounded-sm font-mono text-[10px] font-medium"
      style={{ background: t.bg, color: t.fg }}
    >
      {icon}
      {children}
    </span>
  );
}

// NAN-814 — above this many distinct source IPs we swap the swim-lane viz for
// a temporal histogram + top-N leaderboard. At one row per IP a 859-event
// match produced a ~12,000px scrolling wall of dots.
const SWIMLANE_MAX_IPS = 12;

type ResolveEntityType = (fieldName: string) => string | undefined;

function EventTimeline({
  view,
  onEventHover,
  hoveredEventId,
  resolveEntityType,
}: {
  view: MatchView;
  onEventHover: (id: string | null) => void;
  hoveredEventId: string | null;
  resolveEntityType?: ResolveEntityType;
}) {
  const first = view.firstSeen.getTime();
  const last = view.lastSeen.getTime();
  const range = Math.max(last - first, 1000);

  // Lanes track the rule's grouping entity (host / user / ip), not just a
  // source IP — so OCSF host/user-grouped matches render a meaningful lane
  // instead of a single `—`. UDM IP rules still resolve to the IP via the same
  // entity precedence (NAN-1287).
  const entityCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const e of view.events) {
      const label = eventEntityLabel(e, resolveEntityType) || '—';
      counts.set(label, (counts.get(label) || 0) + 1);
    }
    return counts;
  }, [view.events, resolveEntityType]);
  const timedCount = useMemo(
    () => view.events.filter((e) => extractEventTime(e) !== undefined).length,
    [view.events],
  );

  const noun = entityNoun(view.entity.type);
  const useSwimLanes = entityCounts.size <= SWIMLANE_MAX_IPS;

  if (timedCount === 0) {
    return (
      <div className="rounded-md border border-border/70 px-2.5 py-1.5 flex items-center gap-2 bg-card">
        <span className="font-mono text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground font-semibold">
          Event timeline
        </span>
        <span className="font-mono text-[10.5px] text-muted-foreground">
          No event timestamps available for timeline
        </span>
      </div>
    );
  }

  return (
    <div
      className="rounded-md border border-border/70 overflow-hidden"
      style={{ background: 'color-mix(in srgb, var(--foreground) 2%, transparent)' }}
    >
      <div className="px-2.5 py-1.5 flex items-center gap-2 border-b border-border/60">
        <span className="font-mono text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground font-semibold">
          Event timeline
        </span>
        <span className="font-mono text-[10px] text-muted-foreground">
          {view.events.length} events · {entityCounts.size} {noun}{entityCounts.size !== 1 ? 's' : ''}
        </span>
        <span className="ml-auto font-mono text-[10px] text-muted-foreground tabular-nums">
          {absTime(view.firstSeen)} → {absTime(view.lastSeen)}
          <span className="text-muted-foreground/60"> · </span>
          <span className="text-foreground">{(range / 60000).toFixed(1)}m</span>
        </span>
      </div>
      {useSwimLanes ? (
        <EventTimelineSwimLanes
          view={view}
          entities={Array.from(entityCounts.keys())}
          onEventHover={onEventHover}
          hoveredEventId={hoveredEventId}
          resolveEntityType={resolveEntityType}
        />
      ) : (
        <EventTimelineDensity view={view} entityCounts={entityCounts} noun={noun} />
      )}
    </div>
  );
}

function EventTimelineSwimLanes({
  view,
  entities,
  onEventHover,
  hoveredEventId,
  resolveEntityType,
}: {
  view: MatchView;
  entities: string[];
  onEventHover: (id: string | null) => void;
  hoveredEventId: string | null;
  resolveEntityType?: ResolveEntityType;
}) {
  const first = view.firstSeen.getTime();
  const last = view.lastSeen.getTime();
  const range = Math.max(last - first, 1000);
  const entityRow = (label: string | undefined) => Math.max(0, entities.indexOf(label || '—'));
  const rowH = 14;
  const chartH = entities.length * rowH + 12;

  return (
    <div className="px-3 py-2">
      <div className="relative" style={{ height: chartH + 20 }}>
        {/* Row labels — truncated to the label gutter; full value on hover. */}
        <TooltipProvider delayDuration={200}>
          <div className="absolute left-3 top-2 flex flex-col" style={{ gap: '2px' }}>
            {entities.map((label) => (
              <Tooltip key={label}>
                <TooltipTrigger asChild>
                  <div
                    className="font-mono text-[9px] text-muted-foreground/70 tabular-nums truncate cursor-default"
                    style={{ height: rowH, lineHeight: `${rowH}px`, width: 84 }}
                  >
                    {label}
                  </div>
                </TooltipTrigger>
                <TooltipContent side="right" className="font-mono text-[10px]">
                  {label}
                </TooltipContent>
              </Tooltip>
            ))}
          </div>
        </TooltipProvider>
        {/* Events */}
        <div className="absolute top-2 right-3" style={{ left: 100, height: chartH }}>
          <div
            className="absolute left-0 right-0 bottom-2 h-px"
            style={{ background: 'color-mix(in srgb, var(--foreground) 8%, transparent)' }}
          />
          {view.events.map((e, i) => {
            const t = extractEventTime(e);
            if (!t) return null;
            const x = ((t.getTime() - first) / range) * 100;
            const label = eventEntityLabel(e, resolveEntityType);
            const y = entityRow(label) * rowH + rowH / 2 - 3;
            const raw = e as Record<string, unknown>;
            const eventId = typeof raw.id === 'string' ? raw.id : `ev_${i}`;
            const hovered = hoveredEventId === eventId;
            return (
              <div
                key={eventId}
                onMouseEnter={() => onEventHover(eventId)}
                onMouseLeave={() => onEventHover(null)}
                className="absolute cursor-pointer"
                style={{
                  left: `calc(${x}% - 3px)`,
                  top: y,
                  width: 6,
                  height: 6,
                  borderRadius: 2,
                  background: hovered ? 'var(--destructive)' : 'var(--warning)',
                  outline: hovered ? '2px solid color-mix(in srgb, var(--destructive) 30%, transparent)' : 'none',
                  transition: 'outline 120ms',
                }}
                title={`${absTime(t)} · ${extractAction(e) || 'event'}`}
              />
            );
          })}
          <div className="absolute left-0 right-0 bottom-[-14px] flex justify-between font-mono text-[9px] text-muted-foreground/70 tabular-nums">
            <span>{absTime(view.firstSeen)}</span>
            <span>{absTime(new Date((first + last) / 2))}</span>
            <span>{absTime(view.lastSeen)}</span>
          </div>
        </div>
      </div>
    </div>
  );
}

export function EventTimelineDensity({
  view,
  entityCounts,
  noun,
}: {
  view: MatchView;
  entityCounts: Map<string, number>;
  noun: string;
}) {
  const first = view.firstSeen.getTime();
  const last = view.lastSeen.getTime();
  const range = Math.max(last - first, 1000);

  const BIN_COUNT = 30;
  const TOP_N = 10;

  const bins = useMemo(() => {
    const buckets = new Array(BIN_COUNT).fill(0);
    const binWidth = range / BIN_COUNT;
    for (const e of view.events) {
      const t = extractEventTime(e);
      if (!t) continue;
      const idx = Math.min(BIN_COUNT - 1, Math.max(0, Math.floor((t.getTime() - first) / binWidth)));
      buckets[idx]++;
    }
    return buckets;
  }, [view.events, first, range]);

  const binMax = Math.max(...bins, 1);
  const binWidth = range / BIN_COUNT;

  const topIps = useMemo(
    () =>
      Array.from(entityCounts.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, TOP_N),
    [entityCounts],
  );
  const tailCount = entityCounts.size - topIps.length;
  const topMax = topIps[0]?.[1] ?? 1;

  return (
    <div className="p-3 flex flex-col gap-3">
      <div>
        <div
          className="flex items-end gap-[2px]"
          style={{ height: 80, borderBottom: '1px solid color-mix(in srgb, var(--foreground) 8%, transparent)' }}
        >
          {bins.map((count, i) => {
            const h = count === 0 ? 0 : Math.max(2, (count / binMax) * 80);
            const binStart = new Date(first + i * binWidth);
            const binEnd = new Date(first + (i + 1) * binWidth);
            return (
              <div
                key={i}
                className="flex-1 min-w-0"
                style={{
                  height: h,
                  background: 'var(--warning)',
                  borderRadius: 1,
                }}
                title={`${absTime(binStart)} → ${absTime(binEnd)} · ${count} event${count !== 1 ? 's' : ''}`}
              />
            );
          })}
        </div>
        <div className="mt-1 flex justify-between font-mono text-[9px] text-muted-foreground/70 tabular-nums">
          <span>{absTime(view.firstSeen)}</span>
          <span>{absTime(new Date((first + last) / 2))}</span>
          <span>{absTime(view.lastSeen)}</span>
        </div>
      </div>

      <div className="border-t border-border/60 pt-2.5">
        <div className="font-mono text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground font-semibold mb-1.5">
          Top {noun}s
        </div>
        <div className="flex flex-col gap-1">
          {topIps.map(([ip, count]) => (
            <div key={ip} className="flex items-center gap-2 text-[11px]">
              <span className="font-mono text-foreground flex-1 truncate tabular-nums">{ip}</span>
              <div
                className="w-[120px] h-[4px] rounded-full overflow-hidden"
                style={{ background: 'color-mix(in srgb, var(--foreground) 6%, transparent)' }}
              >
                <div
                  className="h-full rounded-full"
                  style={{ width: `${(count / topMax) * 100}%`, background: 'var(--warning)' }}
                />
              </div>
              <span className="font-mono text-[10.5px] text-foreground tabular-nums w-[40px] text-right">
                {count}
              </span>
            </div>
          ))}
        </div>
        {tailCount > 0 && (
          <div className="mt-1.5 font-mono text-[10px] text-muted-foreground">
            + {tailCount.toLocaleString()} more {noun}{tailCount !== 1 ? 's' : ''}
          </div>
        )}
      </div>
    </div>
  );
}

function ActionFrequency({ events }: { events: Record<string, unknown>[] }) {
  const counts = useMemo(() => topActions(events, 8), [events]);
  if (counts.length === 0) return null;
  const max = Math.max(...counts.map((c) => c[1]));

  return (
    <div
      className="rounded-md border border-border/70 overflow-hidden"
      style={{ background: 'color-mix(in srgb, var(--foreground) 2%, transparent)' }}
    >
      <div className="px-2.5 py-1.5 border-b border-border/60">
        <span className="font-mono text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground font-semibold">
          Top attempted actions
        </span>
      </div>
      <div className="p-2.5 flex flex-col gap-1">
        {counts.map(([action, count]) => (
          <div key={action} className="flex items-center gap-2 text-[11px]">
            <span className="font-mono text-foreground flex-1 truncate">{action}</span>
            <div
              className="w-[80px] h-[4px] rounded-full overflow-hidden"
              style={{ background: 'color-mix(in srgb, var(--foreground) 6%, transparent)' }}
            >
              <div
                className="h-full rounded-full"
                style={{ width: `${(count / max) * 100}%`, background: 'var(--primary)' }}
              />
            </div>
            <span className="font-mono text-[10.5px] text-foreground tabular-nums w-[20px] text-right">
              {count}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

interface EntityContextProps {
  view: MatchView;
}

const dim = (text: string) => <span className="text-muted-foreground/60">{text}</span>;

function EntityContext({ view }: EntityContextProps) {
  const unresolved = isUnresolvedEntity(view.entity);
  const { count, loading } = useEntityActivity7d(unresolved ? null : view.entity);
  // Identity lookup — user / role / service subjects only. Returns null when no
  // identity provider is linked or the value doesn't match a directory record.
  const isIdentity = isIdentityType(view.entity.type);
  const identityQuery = isIdentity && !unresolved ? view.entity.raw || view.entity.label : null;
  const { data: identity, loading: identityLoading } = useIdentityUserLookup(identityQuery);

  const header = (
    <div className="px-2.5 py-1.5 border-b border-border/60 flex items-center gap-2">
      <span className="font-mono text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground font-semibold">
        Entity
      </span>
    </div>
  );

  if (unresolved) {
    return (
      <div className="rounded-md border border-border/70 overflow-hidden bg-card">
        {header}
        <div className="p-2.5 flex flex-col gap-1">
          <span className="text-[11.5px] text-foreground font-medium">Unresolved entity</span>
          <span className="text-[10.5px] text-muted-foreground leading-[1.5]">
            No entity value was returned for this match&apos;s group key.
          </span>
        </div>
      </div>
    );
  }

  const events7d = (() => {
    if (loading) return dim('—');
    if (count === null) return dim('unavailable');
    if (count === 0) return <span className="text-muted-foreground/70">none</span>;
    return (
      <span className="font-mono tabular-nums">
        <span className="text-foreground">{count.toLocaleString()}</span>
        <span className="text-muted-foreground"> events in last 7d</span>
      </span>
    );
  })();

  const renderIdentityField = (
    value: string | boolean | undefined,
    kind: 'text' | 'bool',
  ): React.ReactNode => {
    if (identityLoading) return dim('—');
    if (!identity) return dim('no directory record');
    if (kind === 'bool') {
      if (typeof value !== 'boolean') return dim('unknown');
      return (
        <span className={cn('font-mono', value ? 'text-[var(--success)]' : 'text-[var(--warning)]')}>
          {value ? 'yes' : 'no'}
        </span>
      );
    }
    if (typeof value !== 'string' || !value.trim()) return dim('—');
    return <span>{value}</span>;
  };

  const items: Array<{ label: string; value: React.ReactNode; mono?: boolean; title?: string }> = [
    { label: 'Identifier', value: view.entity.raw || view.entity.label, mono: true, title: view.entity.raw || view.entity.label },
    { label: 'Type', value: view.entity.type },
  ];
  if (isIdentity) {
    items.push(
      { label: 'Department', value: renderIdentityField(identity?.department, 'text') },
      { label: 'MFA enabled', value: renderIdentityField(identity?.mfa_enabled, 'bool') },
    );
  }
  if (view.countries.length > 0) {
    items.push({ label: 'Country', value: view.countries.join(', '), mono: true, title: view.countries.join(', ') });
  }
  if (view.asns.length > 0) {
    items.push({ label: 'ASN', value: view.asns.join(', '), mono: true, title: view.asns.join(', ') });
  }
  const windowLabel = eventWindowLabel(view.firstSeen, view.lastSeen);
  items.push(
    { label: 'Event window', value: windowLabel, mono: true, title: windowLabel },
    { label: 'Events (7d)', value: events7d },
  );

  return (
    <div className="rounded-md border border-border/70 overflow-hidden bg-card">
      {header}
      <div className="p-2 flex flex-col gap-[3px]">
        {items.map((it) => (
          <div key={it.label} className="flex items-baseline gap-2 px-1 py-[2px]">
            <span className="font-mono text-[10px] text-muted-foreground w-[96px] shrink-0">{it.label}</span>
            <span
              className={cn(
                'text-[11px] flex-1 truncate',
                it.mono ? 'font-mono text-foreground' : 'text-foreground',
              )}
              title={it.title}
            >
              {it.value}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

// Above this many conditions the card starts collapsed: the evidence above it
// is what an analyst triages first.
const CONDITIONS_COLLAPSE_AT = 4;

function ConditionsShell({
  status,
  children,
}: {
  status: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="rounded-lg border border-border overflow-hidden bg-card">
      <div className="px-3 py-2 flex items-center gap-2 border-b border-border">
        <span className="font-mono text-[11px] text-foreground font-semibold">
          <Term id="rule-condition">Rule conditions</Term>
        </span>
        <span className="ml-auto font-mono text-[10.5px] text-muted-foreground">{status}</span>
      </div>
      {children}
    </div>
  );
}

function PipelineChips({ stages }: { stages: RulePredicatesResponse['pipe_stages'] }) {
  if (stages.length === 0) return null;
  return (
    <div className="px-3 py-2 border-t border-border flex items-start gap-1.5 flex-wrap">
      <span className="h-[18px] inline-flex items-center font-mono text-[10px] uppercase tracking-[0.12em] text-muted-foreground font-semibold">
        Pipeline
      </span>
      {stages.map((stage, i) => (
        <span
          key={`stage-${i}-${stage.command}`}
          className="inline-flex min-w-0 max-w-full items-start gap-1 min-h-[18px] px-1.5 py-[2px] rounded-sm font-mono text-[10px] leading-[14px] font-medium"
          style={{
            background: 'color-mix(in srgb, var(--primary) 12%, transparent)',
            color: 'var(--primary)',
          }}
          title={stage.args || stage.command}
        >
          <span className="shrink-0">{stage.command}</span>
          {stage.args && (
            <span className="min-w-0 whitespace-normal break-words text-foreground/70">
              {stage.args}
            </span>
          )}
        </span>
      ))}
    </div>
  );
}

// NAN-501 — Rule conditions card backed by GET /api/rules/{id}/predicates.
export function RuleConditionsCard({
  data,
  loading = false,
  error = null,
}: {
  data: RulePredicatesResponse | null;
  loading?: boolean;
  error?: { message?: string } | null;
}) {
  const [openOverride, setOpenOverride] = useState<boolean | null>(null);

  if (!data) {
    if (error || !loading) {
      return (
        <ConditionsShell status="unavailable">
          <div className="p-3 text-[11px] text-muted-foreground">
            Rule conditions could not be loaded{error?.message ? `: ${error.message}` : '.'} The rule logic
            tab still shows the full query.
          </div>
        </ConditionsShell>
      );
    }
    return (
      <ConditionsShell status="parsing…">
        <div className="p-3 text-[11px] text-muted-foreground/70">Loading conditions…</div>
      </ConditionsShell>
    );
  }

  // Parser failed — fall back to the raw query.
  if (!data.parsed) {
    return (
      <ConditionsShell status="parser unavailable">
        <div className="p-3">
          <pre className="font-mono text-[11px] text-foreground whitespace-pre-wrap [overflow-wrap:anywhere]">
            {data.raw_query}
          </pre>
          {data.parse_error && (
            <div className="mt-2 font-mono text-[10px] text-destructive/80">
              Parse error: {data.parse_error}
            </div>
          )}
        </div>
      </ConditionsShell>
    );
  }

  const n = data.predicates.length;
  const stages = data.pipe_stages.length;
  const collapsible = n > CONDITIONS_COLLAPSE_AT;
  const open = !collapsible || (openOverride ?? false);
  const summary = (
    <>
      {n} condition{n !== 1 ? 's' : ''}
      {stages > 0 && <> · {stages} stage{stages !== 1 ? 's' : ''}</>}
    </>
  );

  return (
    <div className="rounded-lg border border-border overflow-hidden bg-card">
      {collapsible ? (
        <button
          type="button"
          onClick={() => setOpenOverride(!open)}
          aria-expanded={open}
          className="w-full px-3 py-2 flex items-center gap-2 text-left hover:bg-foreground/[0.03] border-b border-border"
        >
          {open
            ? <ChevronDown className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
            : <ChevronRight className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />}
          <span className="font-mono text-[11px] text-foreground font-semibold">Rule conditions</span>
          <span className="font-mono text-[10.5px] text-muted-foreground">· {summary}</span>
          <span className="ml-auto font-mono text-[10px] text-muted-foreground">{open ? 'hide' : 'show'}</span>
        </button>
      ) : (
        <div className="px-3 py-2 flex items-center gap-2 border-b border-border">
          <Check className="w-3.5 h-3.5 text-success" strokeWidth={1.5} />
          <span className="font-mono text-[11px] text-foreground font-semibold"><Term id="rule-condition">Rule conditions</Term></span>
          <span className="ml-auto font-mono text-[10.5px] text-muted-foreground">{summary}</span>
        </div>
      )}
      {open && (n === 0 ? (
        <div className="p-3 text-[11px] text-muted-foreground">
          No conditions found before the first pipe, so the rule may match every event it reads.
        </div>
      ) : (
        <div className="px-3 py-2 flex flex-col gap-1">
          {data.predicates.map((p, i) => (
            <PredicateRow
              key={`pred-${i}-${p.field ?? ''}-${p.operator ?? ''}`}
              predicate={p}
              first={i === 0}
            />
          ))}
        </div>
      ))}
      <PipelineChips stages={data.pipe_stages} />
    </div>
  );
}

function PredicateRow({
  predicate,
  first,
}: {
  predicate: Predicate;
  first: boolean;
}) {
  const { kind, field, operator, value, values, negated, connector } = predicate;
  const depth = Math.max(0, Math.min(predicate.group_depth ?? 0, 6));
  return (
    <div
      className={cn('flex items-center gap-2 text-[11px] py-[2px]', depth > 0 && 'border-l border-border pl-2')}
      style={depth > 0 ? { marginLeft: depth * 12 } : undefined}
      data-group-depth={depth}
    >
      <span className="font-mono text-[9.5px] uppercase tracking-[0.1em] text-muted-foreground w-[36px] shrink-0 text-right">
        {first ? '' : connector || ''}
      </span>
      {negated && (
        <span className="font-mono text-[9.5px] uppercase tracking-[0.1em] text-destructive font-semibold">
          NOT
        </span>
      )}
      {field && (
        <span className="font-mono text-[11px] text-foreground">{field}</span>
      )}
      {operator && (
        <span
          className="font-mono text-[10px] font-semibold px-1.5 h-[18px] inline-flex items-center rounded-sm"
          style={{
            background: 'color-mix(in srgb, var(--foreground) 6%, transparent)',
            color: 'var(--foreground)',
          }}
        >
          {operator}
        </span>
      )}
      {value !== undefined && value !== null && (
        <span className="font-mono text-[11px] text-foreground/90 truncate" title={value}>
          {value}
        </span>
      )}
      {values && values.length > 0 && (
        <span className="font-mono text-[11px] text-foreground/90 truncate" title={values.join(', ')}>
          ({values.slice(0, 3).join(', ')}
          {values.length > 3 && <span className="text-muted-foreground"> +{values.length - 3} more</span>})
        </span>
      )}
      <span className="ml-auto font-mono text-[9.5px] uppercase tracking-[0.1em] text-muted-foreground/60">
        {kind.replace(/_/g, ' ')}
      </span>
    </div>
  );
}

const DISPOSITION_TONE: Record<MatchDispositionValue, 'neutral' | 'warn' | 'bad' | 'good'> = {
  unclassified: 'neutral',
  true_positive: 'bad',
  false_positive: 'warn',
  benign: 'good',
};

const DISPOSITION_ORDER: MatchDispositionValue[] = ['unclassified', 'true_positive', 'false_positive', 'benign'];

/** Review toggle + disposition selector for one match (needs `detections:edit`). */
function TriageControls({
  view,
  reviewed,
  disposition,
  onChange,
}: {
  view: MatchView;
  reviewed: boolean;
  disposition: MatchDispositionValue;
  onChange: (patch: Partial<DetectionMatch>) => void;
}) {
  const { toast } = useToast();
  const { mutate: markReviewed, loading: marking } = useMarkMatchReviewed();
  const { mutate: unmarkReviewed, loading: unmarking } = useUnmarkMatchReviewed();
  const { mutate: setDisposition, loading: classifying } = useSetMatchDisposition();
  const busy = marking || unmarking || classifying;

  const toggleReviewed = async () => {
    try {
      const res = reviewed ? await unmarkReviewed(view.id) : await markReviewed(view.id);
      onChange({ reviewed: res.reviewed, reviewed_at: res.reviewed_at ?? undefined });
      toast({ title: res.reviewed ? 'Match marked reviewed' : 'Review cleared' });
    } catch {
      toast({ title: 'Could not update review', description: 'The match was not changed.', variant: 'destructive' });
    }
  };

  const classify = async (next: MatchDispositionValue) => {
    if (next === disposition) return;
    try {
      await setDisposition({ id: view.id, disposition: next });
      onChange({ disposition: next });
      toast({ title: `Disposition: ${DISPOSITION_LABELS[next]}` });
    } catch {
      toast({ title: 'Could not set disposition', description: 'The match was not changed.', variant: 'destructive' });
    }
  };

  return (
    <>
      <button
        type="button"
        onClick={toggleReviewed}
        disabled={busy}
        aria-pressed={reviewed}
        className={cn(
          'h-7 px-2 rounded-md border text-[11px] font-medium flex items-center gap-1.5 disabled:opacity-50',
          reviewed
            ? 'border-[color-mix(in_srgb,var(--success)_40%,transparent)] text-[var(--success)] hover:bg-foreground/5'
            : 'border-border text-foreground hover:bg-foreground/5',
        )}
      >
        <Check className="w-3 h-3" strokeWidth={1.5} />
        {reviewed ? 'Reviewed' : 'Mark reviewed'}
      </button>
      <select
        aria-label="Disposition"
        value={disposition}
        disabled={busy}
        onChange={(e) => classify(e.target.value as MatchDispositionValue)}
        className="h-7 px-1.5 rounded-md border border-border bg-background text-[11px] font-mono text-foreground disabled:opacity-50"
      >
        {DISPOSITION_ORDER.map((d) => (
          <option key={d} value={d}>{DISPOSITION_LABELS[d]}</option>
        ))}
      </select>
    </>
  );
}

export interface MatchesDetailProps {
  view: MatchView | null;
  alertGenerated: boolean;
  linkedAlertId?: string;
  linkedAlertTitle?: string;
  onOpenInSearch: (view: MatchView) => void;
  onRunRuleQuery?: (view: MatchView) => void;
  /** Detection rule id, used for parsed-predicate fetch (NAN-501). */
  ruleId?: string;
  ruleName?: string;
  /** `detections:edit` — shows the review / disposition controls. */
  canEdit?: boolean;
  /** A review or disposition change landed; the page refreshes its lists. */
  onMatchMutated?: (id: string, patch: Partial<DetectionMatch>) => void;
  /** Profile-aware entity classifier for the timeline lanes (NAN-1296). */
  resolveEntityType?: ResolveEntityType;
}

export function MatchesDetail({
  view,
  alertGenerated,
  linkedAlertId,
  linkedAlertTitle,
  onOpenInSearch,
  onRunRuleQuery,
  ruleId,
  ruleName,
  canEdit = false,
  onMatchMutated,
  resolveEntityType,
}: MatchesDetailProps) {
  const [hoveredEventId, setHoveredEventId] = useState<string | null>(null);
  const matchMttd = useMemo(() => (view ? meanTimeToDetect([view]) : null), [view]);
  // NAN-501 — parsed predicates for the Rule conditions card.
  const { data: predicatesData, loading: predicatesLoading, error: predicatesError } = useRulePredicates(ruleId);

  // Local triage state follows the selected match and any page refresh.
  const [reviewed, setReviewed] = useState(!!view?.raw.reviewed);
  const [disposition, setDisposition] = useState<MatchDispositionValue>(view?.disposition ?? 'unclassified');
  useEffect(() => {
    setReviewed(!!view?.raw.reviewed);
    setDisposition(view?.disposition ?? 'unclassified');
  }, [view?.id, view?.raw.reviewed, view?.disposition]);

  if (!view) {
    return (
      <div className="py-16 px-6 flex flex-col items-center gap-2 text-center">
        <ListFilter className="w-6 h-6 text-muted-foreground/60" strokeWidth={1.5} />
        <div className="text-[12px] text-foreground font-medium">Select a match</div>
      </div>
    );
  }

  const hasMultipleEvents = view.events.length > 1;
  const unresolved = isUnresolvedEntity(view.entity);
  const noun = entityNoun(view.entity.type);
  const alertId = linkedAlertId ?? view.alertId;
  const durationLabel = `${(view.durationMs / 60000).toFixed(1)}-minute`;

  const applyPatch = (patch: Partial<DetectionMatch>) => {
    if (patch.reviewed !== undefined) setReviewed(patch.reviewed);
    if (patch.disposition !== undefined) setDisposition(patch.disposition);
    onMatchMutated?.(view.id, patch);
  };

  return (
    <div className="bg-background">
      <div className="p-5 flex flex-col gap-3">
        {/* Detail header */}
        <div className="flex items-start gap-3">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              {alertGenerated && <Chip tone="bad">Alert generated</Chip>}
              <Chip tone={DISPOSITION_TONE[disposition]}>{DISPOSITION_LABELS[disposition]}</Chip>
              {reviewed && (
                <Chip tone="good" icon={<Check className="w-3 h-3" strokeWidth={1.5} />}>
                  Reviewed
                </Chip>
              )}
              {view.region && <Chip tone="neutral">{view.region}</Chip>}
              {view.isBackcheck ? (
                <Chip tone="neutral" icon={<History className="w-3 h-3" strokeWidth={1.5} />}>Backcheck</Chip>
              ) : matchMttd && (
                <LatencyPill latency={matchMttd} label />
              )}
              <span className="font-mono text-[10.5px] text-muted-foreground">
                Detected {view.detectedAt.toISOString().replace('T', ' ').slice(0, 19)} UTC
              </span>
            </div>
            <h2 className="mt-2 text-[17px] font-semibold text-foreground tracking-[-0.01em] leading-[1.25]">
              {view.isAggregate ? (
                <><Term id="aggregate-match">Aggregate match</Term> against <span className="font-mono text-primary">{view.entity.label}</span></>
              ) : hasMultipleEvents ? (
                <>Detection fired against <span className="font-mono text-primary">{view.entity.label}</span></>
              ) : (
                <>Single-event match: <span className="font-mono">{view.topActionName || 'Matched event'}</span></>
              )}
            </h2>
            {ruleName && (
              <div className="mt-1 text-[10.5px] text-muted-foreground">
                Rule: <span className="font-mono text-foreground [overflow-wrap:anywhere]">{ruleName}</span>
              </div>
            )}
            <p className="mt-1 text-[12px] text-muted-foreground leading-[1.55]">
              {view.isAggregate ? (
                <>
                  A <span className="text-foreground font-medium">stats</span> aggregate
                  matched all rule filters
                  {(view.aggregateHighlight || view.topActionName) && (
                    <> — <span className="font-mono text-foreground">{view.aggregateHighlight || view.topActionName}</span></>
                  )}
                  {view.durationMs > 0 && (
                    <> over a <span className="text-foreground font-medium">{durationLabel}</span> window</>
                  )}
                  .
                </>
              ) : hasMultipleEvents ? (
                <>
                  {unresolved ? 'This match has ' : `This ${noun} generated `}
                  <span className="text-foreground font-medium">{view.eventCount.toLocaleString()}</span>{' '}
                  <Term id="contributing-events">contributing events</Term>
                  {view.uniqueIps > 0 && (
                    <>
                      {' '}across <span className="text-foreground font-medium">{view.uniqueIps}</span> IP
                      {view.uniqueIps !== 1 ? 's' : ''}
                    </>
                  )}
                  {' '}over a <span className="text-foreground font-medium">{durationLabel}</span> window
                  {view.eventsTruncated && view.eventCount > view.events.length && (
                    <> ({view.events.length.toLocaleString()} stored, truncated)</>
                  )}
                  .
                </>
              ) : (
                <>Single event matched all rule filters.</>
              )}
            </p>
          </div>
          <div className="flex items-center gap-1 shrink-0 flex-wrap justify-end">
            {canEdit && (
              <TriageControls
                view={view}
                reviewed={reviewed}
                disposition={disposition}
                onChange={applyPatch}
              />
            )}
            {onRunRuleQuery && (
              <button
                type="button"
                onClick={() => onRunRuleQuery(view)}
                className="h-7 px-2 rounded-md border border-border hover:bg-muted text-[11px] font-medium"
              >
                Run rule query
              </button>
            )}
            <button
              type="button"
              onClick={() => onOpenInSearch(view)}
              className="h-7 px-2 rounded-md bg-primary text-[var(--brand-ink)] hover:bg-primary/90 text-[11px] font-medium flex items-center gap-1.5"
            >
              <Search className="w-3 h-3" strokeWidth={1.5} />
              Open in search
              <ArrowRight className="w-3 h-3" strokeWidth={1.5} />
            </button>
          </div>
        </div>

        {/* Timeline */}
        {hasMultipleEvents && (
          <EventTimeline
            view={view}
            onEventHover={setHoveredEventId}
            hoveredEventId={hoveredEventId}
            resolveEntityType={resolveEntityType}
          />
        )}

        {/* Evidence first: what fired, against whom, how often. */}
        <div className="grid grid-cols-[1fr_320px] @max-[1100px]:grid-cols-1 gap-3">
          <div className="flex flex-col gap-3 min-w-0">
            {hasMultipleEvents && <ActionFrequency events={view.events} />}
            <EventViewer
              key={view.id}
              events={view.events}
              matchDetectedAt={view.detectedAt}
              hoveredId={hoveredEventId}
              onHover={setHoveredEventId}
              isAggregate={view.isAggregate}
              totalEventCount={view.eventCount}
              eventsTruncated={view.eventsTruncated}
            />
          </div>
          <div className="flex flex-col gap-3">
            <EntityContext view={view} />

            {/* Linked alerts / cases */}
            <div className="rounded-md border border-border/70 overflow-hidden bg-card">
              <div className="px-2.5 py-1.5 border-b border-border/60 flex items-center">
                <span className="font-mono text-[9.5px] uppercase tracking-[0.12em] text-muted-foreground font-semibold">
                  Linked
                </span>
              </div>
              <div className="p-2 flex flex-col gap-1.5">
                {alertGenerated && alertId ? (
                  <Link
                    to={`/alerts/${alertId}`}
                    className="group block px-2 py-1.5 rounded border border-destructive/30 bg-destructive/[0.05] hover:bg-destructive/[0.1] transition-colors"
                    title="Open alert"
                  >
                    <div className="flex items-center gap-1.5 font-mono text-[10px] text-destructive font-medium">
                      <FileText className="w-3 h-3" strokeWidth={1.5} />
                      <span className="truncate">{alertId}</span>
                      <ArrowUpRight className="w-3 h-3 ml-auto opacity-60 group-hover:opacity-100" strokeWidth={1.5} />
                    </div>
                    {linkedAlertTitle && (
                      <div className="text-[10.5px] text-foreground mt-0.5 truncate">{linkedAlertTitle}</div>
                    )}
                  </Link>
                ) : (
                  <div className="px-2 py-2 text-[10.5px] text-muted-foreground leading-[1.5]">
                    No linked alerts or cases.
                  </div>
                )}
              </div>
            </div>

            {/* Recent activity for this entity */}
            <RecentActivityCard view={view} />
          </div>
        </div>

        {/* Rule conditions — parsed nPL predicates (NAN-501). */}
        <RuleConditionsCard
          data={predicatesData as RulePredicatesResponse | null}
          loading={predicatesLoading}
          error={predicatesError}
        />
      </div>
    </div>
  );
}
