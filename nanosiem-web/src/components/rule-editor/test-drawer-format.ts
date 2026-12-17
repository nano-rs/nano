// SPDX-License-Identifier: AGPL-3.0-or-later

// Pure formatting helpers for the rule TestDrawer: which fields a result row
// previews (ordered by the active schema profile), how a cell value reads, and
// which timestamp a row carries. Kept out of the component so they are unit
// tested directly.

import { SEMANTIC_FIELDS, type SemanticField } from '@/lib/schema-fields';
import { isClickHouseDefault } from '@/lib/utils';
import {
  flattenVendorValue,
  formatVendorField,
  isEmptyJsonContainerString,
  isInternalBookkeepingField,
  isPlainObject,
  MAX_FLATTENED_LEAVES,
  RAW_TEXT_FIELDS,
  tryParseJsonStructured,
} from '@/lib/vendor-fields';

const PREVIEW_CONCEPTS: readonly SemanticField[] = [
  'user', 'srcIp', 'destIp', 'srcHost', 'destHost', 'httpMethod', 'httpStatus',
  'url', 'eventType', 'processName', 'fileHash', 'filePath',
];

/** OCSF identity / routing columns the concept table does not list first. */
const OCSF_EXTRA_KEYS = [
  'actor.user.email_addr',
  'actor.user.uid',
  'user.email_addr',
  'user.uid',
  'device.hostname',
  'metadata.log_source',
];

/** Risk dataset rows (`dataset: risk`) carry these instead of event fields. */
const RISK_KEYS = ['entity', 'entity_type', 'score_24h'];

/** Columns an aggregate (`| stats …`) rule returns. */
const AGGREGATE_KEYS = ['count', 'dc', 'sum', 'avg', 'max', 'min'];

/**
 * Preview keys for a TestDrawer row, ordered by the active profile: on OCSF the
 * OCSF columns come first; on a legacy UDM deployment the UDM names do. Risk
 * and aggregate columns follow, then raw CloudTrail keys and the routing key.
 */
export function buildPreviewKeys(isOcsf: boolean): string[] {
  const out: string[] = [];
  const add = (c: string) => {
    if (!out.includes(c)) out.push(c);
  };
  const addOcsf = () => {
    for (const k of [...PREVIEW_CONCEPTS, 'parentProcessName', 'fileName'] as SemanticField[]) {
      for (const c of SEMANTIC_FIELDS[k].ocsf) add(c);
    }
    for (const c of OCSF_EXTRA_KEYS) add(c);
  };
  const addUdm = () => {
    for (const k of PREVIEW_CONCEPTS) {
      add(SEMANTIC_FIELDS[k].udm[0]);
      if (k === 'httpStatus') add('status_code');
      if (k === 'eventType') add('event_id');
    }
  };
  if (isOcsf) {
    addOcsf();
    addUdm();
  } else {
    addUdm();
    addOcsf();
  }
  for (const c of RISK_KEYS) add(c);
  for (const c of AGGREGATE_KEYS) add(c);
  add('eventName');
  add('sourceIPAddress');
  add('source_type');
  return out;
}

const FIELD_PREVIEW_MAX = 260;

// 2001-09-09 .. 2286-11-20 in epoch milliseconds.
const EPOCH_MS_MIN = 1_000_000_000_000;
const EPOCH_MS_MAX = 9_999_999_999_999;

const TIME_KEY = /(^|[._])(time|timestamp|_?first_seen|_?last_seen|created_at|updated_at)$|_time$/i;

/** `2026-12-05 16:45:03 UTC` — explicit date and zone, no locale guessing. */
export function formatUtc(d: Date): string {
  if (Number.isNaN(d.getTime())) return '';
  return `${d.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

function isEpochMs(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= EPOCH_MS_MIN && v <= EPOCH_MS_MAX;
}

/**
 * One cell value as text: scalar arrays join with `, ` (no `["…"]` JSON
 * brackets), epoch-millisecond numbers on time-like keys render as UTC, and
 * objects fall back to JSON.
 */
export function formatTestValue(v: unknown, key = ''): string {
  if (v === null || v === undefined) return '—';
  if (v instanceof Date) return formatUtc(v) || '—';
  if (typeof v === 'number') {
    if (key && TIME_KEY.test(key) && isEpochMs(v)) return formatUtc(new Date(v));
    return String(v);
  }
  if (typeof v === 'boolean') return String(v);
  if (typeof v === 'string') return v;
  if (Array.isArray(v) && v.every((x) => x === null || x === undefined || typeof x !== 'object')) {
    const items = v
      .filter((x) => x !== null && x !== undefined && (typeof x !== 'string' || x.trim() !== ''))
      .map((x) => String(x));
    return items.length > 0 ? items.join(', ') : '—';
  }
  return JSON.stringify(v);
}

/** Value of `field` (flat dotted key first, then nested walk) for a row preview. */
export function getFieldValue(event: Record<string, unknown>, field: string): string {
  let v: unknown;
  if (Object.prototype.hasOwnProperty.call(event, field)) {
    v = event[field];
  } else {
    v = event;
    for (const p of field.split('.')) {
      if (v === null || v === undefined || typeof v !== 'object') return '';
      v = (v as Record<string, unknown>)[p];
    }
  }
  if (v === null || v === undefined) return '';
  if (typeof v === 'string') {
    if (v.trim() === '') return '';
    if (!RAW_TEXT_FIELDS.has(field) && isEmptyJsonContainerString(v)) return '';
  }
  if (isPlainObject(v) && Object.keys(v).length === 0) return '';
  if (Array.isArray(v) && v.length === 0) return '';
  if (isClickHouseDefault(v, field)) return '';
  const s = formatTestValue(v, field);
  if (s === '—') return '';
  return s.length > FIELD_PREVIEW_MAX ? `${s.slice(0, FIELD_PREVIEW_MAX)}…` : s;
}

const TIME_FIELDS = [
  '_match_event_time',
  'time',
  'timestamp',
  'last_seen',
  '_last_seen',
  'first_seen',
  '_first_seen',
];

function toDate(v: unknown): Date | undefined {
  if (isEpochMs(v)) return new Date(v);
  if (typeof v !== 'string' || !v.trim()) return undefined;
  const s = v.trim();
  if (/^\d{13}$/.test(s)) return new Date(Number(s));
  // ClickHouse `YYYY-MM-DD HH:MM:SS[.fff]` without a zone is UTC.
  const iso = /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(s)
    ? `${s.replace(' ', 'T')}Z`
    : s;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? undefined : d;
}

/**
 * The row's event time: the engine's `_match_event_time`, then OCSF `time`,
 * `timestamp`, and an aggregate's `last_seen` / `first_seen`. Accepts ISO /
 * ClickHouse strings and epoch milliseconds.
 */
export function extractTestEventTime(event: Record<string, unknown>): Date | undefined {
  for (const k of TIME_FIELDS) {
    const d = toDate(event[k]);
    if (d && !isClickHouseZero(d)) return d;
  }
  return undefined;
}

function isClickHouseZero(d: Date): boolean {
  return d.getTime() <= 0;
}

function isScalarArray(v: unknown): boolean {
  return Array.isArray(v) && v.every((x) => x === null || x === undefined || typeof x !== 'object');
}

function hasAnyScalarItem(arr: unknown[]): boolean {
  return arr.some((x) => x !== null && x !== undefined && (typeof x !== 'string' || x.trim() !== ''));
}

function isVendorContainerKey(key: string, isOcsf: boolean): boolean {
  return key === 'unmapped' || (isOcsf && key === 'ext');
}

function isVendorPrefixedKey(key: string, isOcsf: boolean): boolean {
  return key.startsWith('unmapped.') || (isOcsf && key.startsWith('ext.'));
}

function canonicalDetailKey(key: string, isOcsf: boolean): string {
  if (isVendorPrefixedKey(key, isOcsf)) {
    return formatVendorField(key, { isOcsf }).canonicalPath;
  }
  return key;
}

function tryParseEventObject(v: unknown): Record<string, unknown> | null {
  if (isPlainObject(v)) return v;
  const parsed = tryParseJsonStructured(v);
  return parsed?.kind === 'object' ? parsed.value : null;
}

const MAX_EVENT_UNWRAP_DEPTH = 8;

function unwrapOcsfEventInto(
  obj: Record<string, unknown>,
  prefix: string,
  depth: number,
  out: [string, unknown][],
  maxLeaves: number,
): void {
  if (out.length >= maxLeaves) return;
  if (depth > MAX_EVENT_UNWRAP_DEPTH) {
    if (prefix && Object.keys(obj).length > 0) out.push([prefix, obj]);
    return;
  }
  for (const [k, v] of Object.entries(obj)) {
    if (out.length >= maxLeaves) return;
    if (prefix === '' && k.startsWith('_')) continue;
    const key = prefix ? `${prefix}.${k}` : k;
    if (isInternalBookkeepingField(key)) continue;
    if (v === null || v === undefined) continue;
    if (typeof v === 'string') {
      if (v.trim() === '') continue;
      if (!RAW_TEXT_FIELDS.has(key) && isEmptyJsonContainerString(v)) continue;
    }
    if (isVendorContainerKey(key, true) || isVendorPrefixedKey(key, true)) {
      const remaining = maxLeaves - out.length;
      if (remaining > 0) {
        for (const entry of flattenVendorValue(v, key, depth, remaining)) {
          out.push(entry);
        }
      }
      continue;
    }
    if (isPlainObject(v)) {
      if (Object.keys(v).length > 0) {
        unwrapOcsfEventInto(v, key, depth + 1, out, maxLeaves);
      }
      continue;
    }
    if (Array.isArray(v)) {
      if (v.length === 0) continue;
      if (isScalarArray(v) && !hasAnyScalarItem(v)) continue;
      out.push([key, v]);
      continue;
    }
    out.push([key, v]);
  }
}

/**
 * Expand `unmapped` (and `ext` / raw `event` under OCSF) containers and dotted
 * vendor entries for the rule TestDrawer detail pane, drop empty containers
 * (`{}`, `[]`, `"{}"`, `"[]"`) and internal bookkeeping keys, canonically
 * deduplicate OCSF vendor keys (`ext.foo` vs `unmapped.foo`), and partition
 * into flat vs nested lists. Scalar arrays format inline via `formatTestValue`,
 * so they stay in `flat`.
 */
export function expandTestDetailEntries(
  entries: [string, unknown][],
  isOcsf: boolean,
): { flat: [string, unknown][]; nested: [string, unknown][] } {
  const expanded: [string, unknown][] = [];
  const seen = new Set<string>();
  let deferredUnmapped: unknown;
  let hasDeferredUnmapped = false;
  let deferredExt: unknown;
  let hasDeferredExt = false;
  let deferredEventObj: Record<string, unknown> | null = null;

  const pushUnique = (k: string, v: unknown) => {
    if (expanded.length >= MAX_FLATTENED_LEAVES) return;
    if (isInternalBookkeepingField(k)) return;
    if (Array.isArray(v) && isScalarArray(v) && !hasAnyScalarItem(v)) return;
    const dedupeKey = canonicalDetailKey(k, isOcsf);
    if (seen.has(dedupeKey)) return;
    seen.add(dedupeKey);
    expanded.push([k, v]);
  };

  for (const [k, v] of entries) {
    if (isInternalBookkeepingField(k)) continue;
    if (k === 'unmapped') {
      deferredUnmapped = v;
      hasDeferredUnmapped = true;
      continue;
    }
    if (isOcsf && k === 'ext') {
      deferredExt = v;
      hasDeferredExt = true;
      continue;
    }
    if (isOcsf && k === 'event') {
      const eventObj = tryParseEventObject(v);
      if (eventObj) {
        deferredEventObj = eventObj;
        continue;
      }
    }
    if (isVendorPrefixedKey(k, isOcsf)) {
      const remaining = MAX_FLATTENED_LEAVES - expanded.length;
      if (remaining > 0) {
        for (const [vk, vv] of flattenVendorValue(v, k, 0, remaining)) {
          pushUnique(vk, vv);
        }
      }
      continue;
    }
    if (isPlainObject(v) && Object.keys(v).length === 0) continue;
    if (Array.isArray(v) && v.length === 0) continue;
    if (typeof v === 'string' && v.trim() === '') continue;
    if (!RAW_TEXT_FIELDS.has(k) && isEmptyJsonContainerString(v)) continue;
    pushUnique(k, v);
  }

  // Expand `unmapped` before OCSF `ext` so canonical `unmapped.*` wins.
  if (hasDeferredUnmapped && expanded.length < MAX_FLATTENED_LEAVES) {
    for (const [vk, vv] of flattenVendorValue(
      deferredUnmapped,
      'unmapped',
      0,
      MAX_FLATTENED_LEAVES - expanded.length,
    )) {
      pushUnique(vk, vv);
    }
  }
  if (hasDeferredExt && expanded.length < MAX_FLATTENED_LEAVES) {
    for (const [vk, vv] of flattenVendorValue(
      deferredExt,
      'ext',
      0,
      MAX_FLATTENED_LEAVES - expanded.length,
    )) {
      pushUnique(vk, vv);
    }
  }
  if (deferredEventObj && expanded.length < MAX_FLATTENED_LEAVES) {
    const eventEntries: [string, unknown][] = [];
    unwrapOcsfEventInto(
      deferredEventObj,
      '',
      0,
      eventEntries,
      MAX_FLATTENED_LEAVES - expanded.length,
    );
    for (const [ek, ev] of eventEntries) {
      pushUnique(ek, ev);
    }
  }

  expanded.sort(([a], [b]) => {
    const aVendor = isVendorPrefixedKey(a, isOcsf) || isVendorContainerKey(a, isOcsf) ? 1 : 0;
    const bVendor = isVendorPrefixedKey(b, isOcsf) || isVendorContainerKey(b, isOcsf) ? 1 : 0;
    if (aVendor !== bVendor) return aVendor - bVendor;
    return canonicalDetailKey(a, isOcsf).localeCompare(canonicalDetailKey(b, isOcsf));
  });

  const flat: [string, unknown][] = [];
  const nested: [string, unknown][] = [];
  for (const entry of expanded) {
    const [, v] = entry;
    if (v === null || typeof v !== 'object' || v instanceof Date || isScalarArray(v)) {
      flat.push(entry);
    } else {
      nested.push(entry);
    }
  }
  return { flat, nested };
}
