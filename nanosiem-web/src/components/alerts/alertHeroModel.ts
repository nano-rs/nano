// SPDX-License-Identifier: AGPL-3.0-or-later

// Pure helpers of the alert hero: event-time window (raw events, numeric
// epochs, aggregate first/last-seen spans), UTC formatting, top entities and
// the Search pivot for one entity.

import {
  extractEntity,
  extractEventTime,
  type MatchEntity,
} from '@/components/matches/helpers';
import { parseUTCTimestamp } from '@/lib/date-utils';
import { nplQuotedBody } from '@/lib/npl-quote';
import { buildMultiFieldFilter, type SchemaProfileId, type SemanticField } from '@/lib/schema-fields';

/** `YYYY-MM-DD HH:MM:SS UTC`: every hero timestamp, date included. */
export function fmtUtc(d: Date): string {
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

/**
 * A numeric epoch as a Date. OCSF `time` is epoch milliseconds; other
 * producers use seconds, microseconds or nanoseconds. The magnitude decides.
 */
export function epochToDate(n: number): Date | undefined {
  if (!Number.isFinite(n) || n <= 0) return undefined;
  let ms: number;
  if (n < 1e11) ms = n * 1000; // seconds
  else if (n < 1e14) ms = n; // milliseconds
  else if (n < 1e17) ms = n / 1000; // microseconds
  else ms = n / 1e6; // nanoseconds
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? undefined : d;
}

function toDate(v: unknown): Date | undefined {
  if (typeof v === 'number') return epochToDate(v);
  if (typeof v === 'string' && v.trim()) {
    if (/^\d+(\.\d+)?$/.test(v.trim())) return epochToDate(Number(v));
    const d = parseUTCTimestamp(v);
    return Number.isNaN(d.getTime()) ? undefined : d;
  }
  return undefined;
}

/** Times one matched event contributes: both ends of an aggregate row's
 *  `_first_seen` / `_last_seen` span, else its single event time (the server
 *  envelope, a string field, or a numeric OCSF `time`). */
export function eventTimes(e: Record<string, unknown>): Date[] {
  const first = toDate(e._first_seen ?? e.first_seen);
  const last = toDate(e._last_seen ?? e.last_seen);
  if (first || last) return [first, last].filter((d): d is Date => d != null);
  const t = extractEventTime(e) ?? toDate(e.time) ?? toDate(e.timestamp);
  return t && !Number.isNaN(t.getTime()) ? [t] : [];
}

export interface EventWindow {
  first: Date;
  last: Date;
  durationMs: number;
}

/** First → last event time across the matched events, or null when none
 *  carries a time. */
export function eventWindow(events: readonly Record<string, unknown>[]): EventWindow | null {
  let min = Infinity;
  let max = -Infinity;
  for (const e of events) {
    for (const d of eventTimes(e)) {
      const t = d.getTime();
      if (t < min) min = t;
      if (t > max) max = t;
    }
  }
  if (!Number.isFinite(min)) return null;
  return { first: new Date(min), last: new Date(max), durationMs: max - min };
}

/** One sentence for an alert raised by the late event check: when its oldest event happened and
 *  when that event reached nano. Null for every other alert. The same text as the notification
 *  (`nanosiem-core/src/detection/late_event.rs`). */
export function lateEventNote(events: readonly Record<string, unknown>[]): string | null {
  let oldest: { eventMs: number; event: Record<string, unknown> } | null = null;
  for (const event of events) {
    const eventMs = event._nano_late_event_ms;
    if (typeof eventMs === 'number' && (!oldest || eventMs < oldest.eventMs)) {
      oldest = { eventMs, event };
    }
  }
  if (!oldest) return null;
  const { _nano_late_arrived_ms: at, _nano_late_arrived_after_ms: after } = oldest.event;
  const arrived =
    typeof at === 'number'
      ? `at ${fmtUtc(new Date(at))}`
      : typeof after === 'number'
        ? `after ${fmtUtc(new Date(after))}`
        : null;
  if (!arrived) return null;
  return `Late event: its time stamp is ${fmtUtc(new Date(oldest.eventMs))}. It reached nano ${arrived}, and nano checked it later.`;
}

export interface TopEntity extends MatchEntity {
  count: number;
}

/** The most frequent subjects of the matched events (schema-aware when the
 *  caller passes the active profile's resolver). */
export function topEntities(
  events: readonly Record<string, unknown>[],
  resolveEntityType?: (fieldName: string) => string | undefined,
  limit = 5,
): TopEntity[] {
  const m = new Map<string, TopEntity>();
  for (const e of events) {
    const ent = extractEntity([e], resolveEntityType);
    if (ent.id === 'unknown') continue;
    const cur = m.get(ent.id);
    if (cur) cur.count += 1;
    else m.set(ent.id, { ...ent, count: 1 });
  }
  return [...m.values()].sort((a, b) => b.count - a.count).slice(0, limit);
}

const ENTITY_QUERY_CONCEPTS: Partial<Record<MatchEntity['type'], readonly SemanticField[]>> = {
  user: ['user'],
  role: ['user'],
  service: ['user'],
  host: ['host', 'destHost'],
  ip: ['srcIp', 'destIp'],
};

/** nPL that finds an entity's activity: every column of its concept OR'ed
 *  (OCSF placement is class-dependent), or a quoted free-text term. */
export function entitySearchQuery(entity: MatchEntity, profile: SchemaProfileId = 'ocsf'): string | null {
  const raw = (entity.raw || entity.label || '').trim();
  if (!raw) return null;
  const escaped = nplQuotedBody(raw);
  if ((entity.type === 'user' || entity.type === 'role' || entity.type === 'service') && raw.startsWith('arn:')) {
    return `"${escaped}"`;
  }
  const concepts = ENTITY_QUERY_CONCEPTS[entity.type];
  if (!concepts) return `"${escaped}"`;
  return buildMultiFieldFilter(profile, concepts, raw);
}
