// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { formatUTCCompact } from '@/lib/date-utils';
import { nplFieldEquals } from '@/lib/npl-quote';
import { parseTimestampAsUTC } from '@/lib/parse-timestamp-utc';

export interface SourceLatestEventsCardProps {
  sourceSlugs: string[];
  searchField: string;
  canSearch: boolean;
}

const GENERIC_PLACEHOLDERS = new Set([
  'other',
  'unknown',
  'unspecified',
  'n/a',
  'none',
  'null',
  '-',
]);

const ZERO_DEFAULT_PATHS = new Set(['http_response.code', 'src_endpoint.port', 'dst_endpoint.port']);

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function getNestedEventObject(obj: Record<string, unknown>): Record<string, unknown> | null {
  const raw = obj.event;
  if (isPlainRecord(raw)) return raw;
  if (typeof raw === 'string' && raw.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(raw);
      if (isPlainRecord(parsed)) return parsed;
    } catch {
      /* not JSON */
    }
  }
  return null;
}

function lookupPathInRecord(obj: Record<string, unknown>, path: string): unknown {
  if (path in obj && obj[path] != null && typeof obj[path] !== 'object') {
    return obj[path];
  }
  const parts = path.split('.');
  let cur: unknown = obj;
  for (const part of parts) {
    if (isPlainRecord(cur) && part in cur) {
      cur = cur[part];
    } else {
      return undefined;
    }
  }
  return cur != null && typeof cur !== 'object' ? cur : undefined;
}

function lookupScalar(
  ev: Record<string, unknown>,
  path: string,
  nestedEvent?: Record<string, unknown> | null,
): unknown {
  const direct = lookupPathInRecord(ev, path);
  if (direct !== undefined) return direct;
  if (isPlainRecord(ev.fields)) {
    const inFields = lookupPathInRecord(ev.fields, path);
    if (inFields !== undefined) return inFields;
  }
  const resolvedEvent = nestedEvent === undefined ? getNestedEventObject(ev) : nestedEvent;
  if (resolvedEvent) {
    const inEvent = lookupPathInRecord(resolvedEvent, path);
    if (inEvent !== undefined) return inEvent;
  }
  return undefined;
}

function scalarToText(val: unknown, path: string): string {
  if (val == null || typeof val === 'object') return '';
  if (ZERO_DEFAULT_PATHS.has(path) && (val === 0 || val === '0')) return '';
  return String(val).trim();
}

function isPlaceholderValue(value: string): boolean {
  return GENERIC_PLACEHOLDERS.has(value.trim().toLowerCase());
}

function compactSnippet(raw: string, maxChars = 120): string {
  const single = raw.replace(/\s+/g, ' ').trim();
  return single.length <= maxChars ? single : `${single.slice(0, maxChars - 1)}…`;
}

/**
 * Parse a timestamp from an OCSF or legacy search result row into a valid `Date`.
 * Handles numeric epoch seconds/ms/us/ns, numeric strings, ISO-8601 strings, and
 * naive UTC database timestamps. Returns `null` when absent or unparseable (never
 * `Invalid Date`, `NAN-6201`).
 */
export function parseEventDate(
  ev: Record<string, unknown>,
  nestedEvent?: Record<string, unknown> | null,
): Date | null {
  const resolvedEvent = nestedEvent === undefined ? getNestedEventObject(ev) : nestedEvent;
  const paths = [
    'time',
    'timestamp',
    'metadata.logged_time',
    'metadata.original_time',
    'event_time_ms',
    'event_time',
  ];
  for (const path of paths) {
    const raw = lookupScalar(ev, path, resolvedEvent);
    if (raw == null) continue;
    if (typeof raw === 'number' || (typeof raw === 'string' && /^\d+(\.\d+)?$/.test(raw.trim()))) {
      const num = typeof raw === 'number' ? raw : Number(raw.trim());
      if (!Number.isFinite(num) || num <= 0) continue;
      let ms: number;
      if (num < 1e11) {
        ms = num * 1000;
      } else if (num < 1e14) {
        ms = num;
      } else if (num < 1e17) {
        ms = Math.trunc(num / 1000);
      } else {
        ms = Math.trunc(num / 1e6);
      }
      const d = new Date(ms);
      if (!Number.isNaN(d.getTime())) return d;
      continue;
    }
    if (typeof raw === 'string') {
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('1970-01-01')) continue;
      const d = parseTimestampAsUTC(trimmed);
      if (!Number.isNaN(d.getTime()) && d.getTime() > 0) return d;
    }
  }
  return null;
}

export function formatUtcDateTime(d: Date): string {
  if (Number.isNaN(d.getTime())) return '-';
  const mo = String(d.getUTCMonth() + 1).padStart(2, '0');
  const da = String(d.getUTCDate()).padStart(2, '0');
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  const ss = String(d.getUTCSeconds()).padStart(2, '0');
  return `${mo}-${da} ${hh}:${mm}:${ss}`;
}

function readInformativeField(
  ev: Record<string, unknown>,
  primaryPaths: string[],
  fallbackPaths: string[] = [],
  nestedEvent?: Record<string, unknown> | null,
): string {
  const resolvedEvent = nestedEvent === undefined ? getNestedEventObject(ev) : nestedEvent;
  let firstPlaceholder = '';
  for (const path of primaryPaths) {
    const text = scalarToText(lookupScalar(ev, path, resolvedEvent), path);
    if (!text) continue;
    if (!isPlaceholderValue(text)) return text;
    if (!firstPlaceholder) firstPlaceholder = text;
  }
  for (const path of fallbackPaths) {
    const text = scalarToText(lookupScalar(ev, path, resolvedEvent), path);
    if (!text) continue;
    if (!isPlaceholderValue(text)) return compactSnippet(text);
    if (!firstPlaceholder) firstPlaceholder = text;
  }
  return firstPlaceholder || '-';
}

export function resolveEventActor(
  ev: Record<string, unknown>,
  nestedEvent?: Record<string, unknown> | null,
): string {
  return readInformativeField(
    ev,
    [
      'actor.user.email_addr',
      'actor.user.name',
      'actor.user.uid',
      'user.email_addr',
      'user.name',
      'user.uid',
      'actor.app_name',
      'device.hostname',
      'src_endpoint.ip',
      'cloud.account.uid',
      'cloud.project_uid',
      'device.ip',
    ],
    [],
    nestedEvent,
  );
}

export function resolveEventAction(
  ev: Record<string, unknown>,
  nestedEvent?: Record<string, unknown> | null,
): string {
  const value = readInformativeField(
    ev,
    [
      'api.operation',
      'api.service.name',
      'http_request.url.path',
      'process.name',
      'query.hostname',
      'file.name',
      'message',
      'activity_name',
      'activity',
      'class_name',
    ],
    ['raw_data'],
    nestedEvent,
  );
  return value === '-' ? value : compactSnippet(value);
}

export function resolveEventOutcome(
  ev: Record<string, unknown>,
  nestedEvent?: Record<string, unknown> | null,
): string {
  return readInformativeField(
    ev,
    [
      'status',
      'status_detail',
      'http_response.code',
      'disposition',
      'severity',
    ],
    [],
    nestedEvent,
  );
}

export function SourceLatestEventsCard({
  sourceSlugs,
  searchField,
  canSearch,
}: SourceLatestEventsCardProps) {
  const queryText = useMemo(() => {
    const clauses = sourceSlugs.filter(Boolean).map((s) => nplFieldEquals(searchField, s));
    if (clauses.length === 0) return '';
    return clauses.length > 1 ? `(${clauses.join(' OR ')})` : clauses[0];
  }, [sourceSlugs, searchField]);

  const eventsQuery = useQuery({
    queryKey: ['log-sources', 'latest-events', queryText],
    queryFn: () => {
      const end = new Date();
      const start = new Date(end.getTime() - 24 * 60 * 60 * 1000);
      return api.search({
        query: queryText,
        time_range: { start: start.toISOString(), end: end.toISOString() },
        limit: 8,
        skip_histogram: true,
        skip_field_stats: true,
      });
    },
    enabled: canSearch && Boolean(queryText),
    staleTime: 30_000,
    retry: 0,
  });

  if (!canSearch || !queryText) return null;

  const events = (eventsQuery.data?.results ?? []) as Array<Record<string, unknown>>;
  const searchHref = `/search#q=${encodeURIComponent(queryText)}`;

  return (
    <section
      aria-label="Latest events"
      data-testid="source-latest-events"
      className="min-w-0 space-y-2.5"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-[14px] font-semibold text-foreground">Latest events</h2>
        <Link
          to={searchHref}
          className="text-[12.5px] font-medium text-primary hover:underline"
        >
          Open in Search
        </Link>
      </div>

      {eventsQuery.isLoading ? (
        <div className="py-4 text-[12.5px] text-muted-foreground">Loading recent events…</div>
      ) : eventsQuery.isError ? (
        <div className="py-4 text-[12.5px] text-muted-foreground">
          Could not load recent events right now.
        </div>
      ) : events.length === 0 ? (
        <div className="py-4 text-[12.5px] text-muted-foreground">
          No events indexed in the last 24 hours.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full table-fixed text-[12.5px]">
            <thead>
              <tr className="border-b border-border text-left text-[12px] text-muted-foreground">
                <th className="py-2 pr-4 font-normal w-[22%]">Time (UTC)</th>
                <th className="py-2 pr-4 font-normal w-[27%]">User</th>
                <th className="py-2 pr-4 font-normal w-[35%]">Action</th>
                <th className="py-2 font-normal w-[16%]">Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60 font-mono text-[12px]">
              {events.map((ev, idx) => {
                const nestedEvent = getNestedEventObject(ev);
                const date = parseEventDate(ev, nestedEvent);
                const user = resolveEventActor(ev, nestedEvent);
                const action = resolveEventAction(ev, nestedEvent);
                const outcome = resolveEventOutcome(ev, nestedEvent);
                return (
                  <tr key={`${date ? date.getTime() : 'no-ts'}-${idx}`} className="hover:bg-card/50">
                    <td
                      className="py-2.5 pr-4 text-foreground/85 whitespace-nowrap tabular-nums"
                      title={date ? formatUTCCompact(date) : undefined}
                    >
                      {date ? formatUtcDateTime(date) : '-'}
                    </td>
                    <td className="py-2.5 pr-4 text-foreground truncate" title={user}>
                      {user}
                    </td>
                    <td className="py-2.5 pr-4 text-foreground truncate" title={action}>
                      {action}
                    </td>
                    <td className="py-2.5 text-foreground/85 truncate" title={outcome}>
                      {outcome}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
