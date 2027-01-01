// SPDX-License-Identifier: AGPL-3.0-or-later

// Pure column derivation and cell formatting helpers for AlertEventsTable.
// Separated from the React component so Fast Refresh stays clean and column
// logic is independently unit-testable.

import { extractEventTime } from '@/components/matches/helpers';
import { flattenEventFields, isHiddenInternalKey } from './alertHeadline';

export interface EventTableColumn {
  /** Stable column key. */
  id: string;
  /** Human-readable column header. */
  label: string;
  /** Candidate flattened field paths mapped into this column, in priority order. */
  paths: readonly string[];
  /** Whether this column renders formatted timestamps. */
  isTimestamp?: boolean;
  /** Render in monospace font (true for technical telemetry). */
  mono?: boolean;
  /** Minimum column width class so long fields stay legible via horizontal scroll. */
  minWidthClass?: string;
}

export interface PreparedEventRow {
  index: number;
  raw: Record<string, unknown>;
  fields: Array<[string, string]>;
  fieldMap: Map<string, string>;
  timestamp: Date | null;
  searchHaystack: string;
}

const TIMESTAMP_PATHS = [
  'time',
  'timestamp',
  '@timestamp',
  'event_time',
  'eventTime',
  'time_dt',
  'first_seen',
] as const;

const ID_PATHS = ['id', 'event_id', 'event_uid', 'canonical_event_id', 'metadata.uid'] as const;

const PRIORITY_COLUMN_SPECS: ReadonlyArray<Omit<EventTableColumn, 'isTimestamp'>> = [
  {
    id: 'source',
    label: 'Source',
    paths: ['metadata.log_source', 'source_type', 'metadata.product.name'],
    mono: true,
    minWidthClass: 'min-w-[128px]',
  },
  {
    id: 'host',
    label: 'Host',
    paths: ['device.hostname', 'src_endpoint.hostname', 'host', 'hostname', 'src_host'],
    mono: true,
    minWidthClass: 'min-w-[136px]',
  },
  {
    id: 'user',
    label: 'User',
    paths: [
      'actor.user.name',
      'user.name',
      'actor.user.email_addr',
      'user.email_addr',
      'actor.user.uid',
      'user.uid',
      'actor_user',
      'user',
    ],
    mono: true,
    minWidthClass: 'min-w-[136px]',
  },
  {
    id: 'src_ip',
    label: 'Src IP',
    paths: ['src_endpoint.ip', 'src_ip', 'sourceIPAddress'],
    mono: true,
    minWidthClass: 'min-w-[120px]',
  },
  {
    id: 'dst_ip',
    label: 'Dst IP',
    paths: ['dst_endpoint.ip', 'dest_ip', 'dst_endpoint.hostname', 'dest_host'],
    mono: true,
    minWidthClass: 'min-w-[120px]',
  },
  {
    id: 'action',
    label: 'Action',
    paths: ['api.operation', 'api_operation', 'eventName', 'activity_name', 'activity'],
    mono: true,
    minWidthClass: 'min-w-[144px]',
  },
  {
    id: 'process',
    label: 'Process',
    paths: ['process.name', 'process_name', 'actor.process.name'],
    mono: true,
    minWidthClass: 'min-w-[128px]',
  },
  {
    id: 'cmd_line',
    label: 'Command Line',
    paths: ['process.cmd_line', 'command_line', 'actor.process.cmd_line'],
    mono: true,
    minWidthClass: 'min-w-[280px]',
  },
  {
    id: 'target',
    label: 'File / Target',
    paths: [
      'file.path',
      'file.name',
      'query.hostname',
      'http_request.url.url_string',
      'url.url_string',
      'secret',
      'secrets',
      'resource',
      'resources',
    ],
    mono: true,
    minWidthClass: 'min-w-[180px]',
  },
  {
    id: 'message',
    label: 'Message',
    paths: ['message', 'headline', 'summary'],
    mono: true,
    minWidthClass: 'min-w-[300px]',
  },
];

/** Maximum extra non-priority columns added to the main table (all fields remain in row detail). */
const MAX_EXTRA_COLUMNS = 12;

/** Maximum inline characters shown in a single table cell (copy + expanded view preserve full text). */
export const MAX_INLINE_CELL_CHARS = 600;

export function formatCompactUtc(d: Date): string {
  const iso = d.toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}`;
}

function formatFullUtc(d: Date): string {
  return `${d.toISOString().replace('T', ' ').slice(0, 23)} UTC`;
}

function humanizeColumnKey(key: string): string {
  const tail = key.split('.').slice(-2).join(' ');
  return tail
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (ch, idx) => (idx === 0 ? ch.toUpperCase() : ch));
}

function collapseInlinePreview(raw: string): string {
  const singleLine = raw.replace(/\s+/g, ' ').trim();
  if (singleLine.length <= MAX_INLINE_CELL_CHARS) return singleLine;
  return `${singleLine.slice(0, MAX_INLINE_CELL_CHARS - 1).trimEnd()}…`;
}

export function prepareEventRows(
  events: readonly Record<string, unknown>[],
  fallbackDate: Date,
): PreparedEventRow[] {
  if (!Array.isArray(events)) return [];
  const rows: PreparedEventRow[] = [];
  for (let index = 0; index < events.length; index++) {
    const raw = events[index];
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
    const fields = flattenEventFields(raw);
    const fieldMap = new Map<string, string>(fields);
    const ts = extractEventTime(raw) ?? fallbackDate;
    const timestamp = Number.isNaN(ts.getTime()) ? null : ts;
    const parts = fields.map(([k, v]) => `${k} ${v}`);
    if (timestamp) {
      parts.push(formatCompactUtc(timestamp), timestamp.toISOString());
    }
    rows.push({
      index,
      raw,
      fields,
      fieldMap,
      timestamp,
      searchHaystack: parts.join('\n').toLowerCase(),
    });
  }
  return rows;
}

/**
 * Derive ordered, non-internal table columns from already-flattened `PreparedEventRow`s
 * (avoids flattening every event twice on render).
 */
export function deriveEventTableColumnsFromRows(
  rows: readonly PreparedEventRow[],
): EventTableColumn[] {
  if (!rows || rows.length === 0) return [];

  const populatedKeys = new Set<string>();
  for (const row of rows) {
    for (const [k, v] of row.fields) {
      if (!isHiddenInternalKey(k) && v.trim()) {
        populatedKeys.add(k);
      }
    }
  }

  const columns: EventTableColumn[] = [
    {
      id: 'timestamp',
      label: 'Timestamp',
      paths: TIMESTAMP_PATHS,
      isTimestamp: true,
      mono: true,
      minWidthClass: 'min-w-[152px]',
    },
  ];

  const claimedKeys = new Set<string>(TIMESTAMP_PATHS);

  for (const spec of PRIORITY_COLUMN_SPECS) {
    const hasMatch = spec.paths.some((p) => populatedKeys.has(p));
    if (!hasMatch) continue;
    columns.push(spec);
    for (const p of spec.paths) claimedKeys.add(p);
  }

  // Defer raw event ID keys so they appear at the end of the horizontal scroll.
  const hasEventId = ID_PATHS.some((p) => populatedKeys.has(p));
  for (const p of ID_PATHS) claimedKeys.add(p);

  // Add remaining populated non-internal keys (sorted deterministically, capped).
  const remaining = [...populatedKeys]
    .filter((k) => !claimedKeys.has(k) && !isHiddenInternalKey(k))
    .sort((a, b) => a.localeCompare(b))
    .slice(0, MAX_EXTRA_COLUMNS);

  for (const key of remaining) {
    columns.push({
      id: `field:${key}`,
      label: humanizeColumnKey(key),
      paths: [key],
      mono: true,
      minWidthClass: 'min-w-[120px]',
    });
  }

  if (hasEventId) {
    columns.push({
      id: 'event_id',
      label: 'Event ID',
      paths: ID_PATHS,
      mono: true,
      minWidthClass: 'min-w-[200px]',
    });
  }

  return columns;
}

/**
 * Derive ordered, non-internal table columns from raw event objects.
 * Prioritizes high-signal analyst fields first, places `Event ID` last
 * so real telemetry leads, and omits `_hunt_*` / `_match_*` / `_nano_*` internal keys.
 */
export function deriveEventTableColumns(
  events: readonly Record<string, unknown>[],
): EventTableColumn[] {
  return deriveEventTableColumnsFromRows(prepareEventRows(events, new Date(0)));
}

export function resolveEventCellValue(
  row: PreparedEventRow,
  col: EventTableColumn,
): { display: string; copyValue: string; title?: string } {
  if (col.isTimestamp) {
    const rawTime = col.paths.map((p) => row.fieldMap.get(p)).find(Boolean);
    if (row.timestamp) {
      return {
        display: formatCompactUtc(row.timestamp),
        copyValue: rawTime ?? row.timestamp.toISOString(),
        title: formatFullUtc(row.timestamp),
      };
    }
    return {
      display: rawTime ? collapseInlinePreview(rawTime) : '',
      copyValue: rawTime ?? '',
    };
  }

  for (const path of col.paths) {
    const val = row.fieldMap.get(path);
    if (val) {
      const preview = collapseInlinePreview(val);
      return {
        display: preview,
        copyValue: val,
        title: val.length > MAX_INLINE_CELL_CHARS ? 'Expand row to inspect full value' : val,
      };
    }
  }
  return { display: '', copyValue: '' };
}
