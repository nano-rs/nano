// SPDX-License-Identifier: AGPL-3.0-or-later

// Pure formatting helpers for the rule TestDrawer: which fields a result row
// previews (ordered by the active schema profile), how a cell value reads, and
// which timestamp a row carries. Kept out of the component so they are unit
// tested directly.

import { SEMANTIC_FIELDS, type SemanticField } from '@/lib/schema-fields';
import { isClickHouseDefault } from '@/lib/utils';
import {
  extractAction,
  extractEntity,
  extractEventTime,
  type MatchEntity,
} from '@/components/matches/helpers';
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

/** Partitioned detail entries returned by [`expandTestDetailEntries`]. */
export interface ExpandedTestDetailEntries {
  /** All flat scalar entries (`ocsfFlat` followed by `unmappedFlat`). */
  flat: [string, unknown][];
  /** Core / OCSF flat entries (excludes `unmapped.*` and OCSF `ext.*`). */
  ocsfFlat: [string, unknown][];
  /** Vendor-specific unmapped flat entries (`unmapped.*` and OCSF `ext.*`). */
  unmappedFlat: [string, unknown][];
  /** Remaining non-scalar nested objects / object arrays. */
  nested: [string, unknown][];
}

/**
 * Expand `unmapped` (and `ext` / raw `event` under OCSF) containers and dotted
 * vendor entries for the rule TestDrawer detail pane, drop empty containers
 * (`{}`, `[]`, `"{}"`, `"[]"`) and internal bookkeeping keys, canonically
 * deduplicate OCSF vendor keys (`ext.foo` vs `unmapped.foo`), and partition
 * into OCSF flat, unmapped vendor flat, and nested lists. Scalar arrays format
 * inline via `formatTestValue`, so they stay in the flat partitions.
 */
export function expandTestDetailEntries(
  entries: [string, unknown][],
  isOcsf: boolean,
): ExpandedTestDetailEntries {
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

  const ocsfFlat: [string, unknown][] = [];
  const unmappedFlat: [string, unknown][] = [];
  const nested: [string, unknown][] = [];
  for (const entry of expanded) {
    const [k, v] = entry;
    if (v === null || typeof v !== 'object' || v instanceof Date || isScalarArray(v)) {
      if (isVendorPrefixedKey(k, isOcsf) || isVendorContainerKey(k, isOcsf)) {
        unmappedFlat.push(entry);
      } else {
        ocsfFlat.push(entry);
      }
    } else {
      nested.push(entry);
    }
  }
  const flat: [string, unknown][] = [...ocsfFlat, ...unmappedFlat];
  return { flat, ocsfFlat, unmappedFlat, nested };
}

export interface TestEventGroupItem {
  event: Record<string, unknown>;
  index: number;
  time?: Date;
  action?: string;
}

export interface TestEventGroup {
  key: string;
  entity: MatchEntity;
  /** Group-by column name when an aggregate row has no standard entity field. */
  groupField?: string;
  items: TestEventGroupItem[];
  count: number;
  earliestTime?: Date;
  latestTime?: Date;
  /** Compact summary of distinct operations/actions seen in this group. */
  actionSummary?: string;
}

const AGG_MEASURE_KEY_SET = new Set(['count', 'dc', 'sum', 'avg', 'max', 'min', 'score_24h', 'score_7d']);
const AGG_NON_GROUP_KEYS = new Set([
  ...AGG_MEASURE_KEY_SET,
  ...TIME_FIELDS,
  'id',
  'source_type',
  'class_uid',
  'message',
  'raw_data',
  'unmapped',
  'ext',
  'event',
]);

const RAW_EVENT_GUARD_KEYS = ['class_uid', 'id', 'raw_data'];

function isNumericScalar(v: unknown): boolean {
  return (
    (typeof v === 'number' && Number.isFinite(v)) ||
    (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v.trim()))
  );
}

function extractAggregateGroupKey(event: Record<string, unknown>): { field: string; value: string } | null {
  if (RAW_EVENT_GUARD_KEYS.some((k) => Object.prototype.hasOwnProperty.call(event, k))) {
    return null;
  }
  const entries = Object.entries(event);
  const hasNamedMeasure = entries.some(
    ([k, v]) => AGG_MEASURE_KEY_SET.has(k) && isNumericScalar(v),
  );
  // Also recognize aliased aggregates (e.g. `| stats count as failures by api.operation`)
  // where a non-time numeric column accompanies a string group-by column.
  const hasAliasedNumericMeasure = entries.some(
    ([k, v]) =>
      !k.startsWith('_') &&
      !AGG_NON_GROUP_KEYS.has(k) &&
      !TIME_KEY.test(k) &&
      isNumericScalar(v),
  );
  if (!hasNamedMeasure && !hasAliasedNumericMeasure) {
    return null;
  }

  // Prefer the first non-numeric string column so numeric measure aliases (or
  // ClickHouse UInt64 counts serialized as digit strings) are never picked as
  // the group-by key.
  for (const [k, v] of entries) {
    if (k.startsWith('_') || AGG_NON_GROUP_KEYS.has(k) || TIME_KEY.test(k)) continue;
    if (
      typeof v === 'string' &&
      v.trim().length > 0 &&
      !isEmptyJsonContainerString(v) &&
      !/^-?\d+(\.\d+)?$/.test(v.trim())
    ) {
      return { field: k, value: v.trim() };
    }
  }
  if (hasNamedMeasure) {
    for (const [k, v] of entries) {
      if (k.startsWith('_') || AGG_NON_GROUP_KEYS.has(k) || TIME_KEY.test(k)) continue;
      if (typeof v === 'string' && v.trim().length > 0 && !isEmptyJsonContainerString(v)) {
        return { field: k, value: v.trim() };
      }
      if (typeof v === 'number' && Number.isFinite(v) && !isClickHouseDefault(v, k)) {
        return { field: k, value: String(v) };
      }
    }
  }
  return null;
}

/**
 * Group matched test events by primary entity (Google SecOps style) for the
 * rule TestDrawer. Groups sort by match count descending, ties broken by latest
 * timestamp descending and then entity label ascending for deterministic order.
 */
export function groupTestEvents(
  events: Record<string, unknown>[],
  resolveEntityType?: (fieldName: string) => string | undefined,
): TestEventGroup[] {
  const byKey = new Map<
    string,
    {
      entity: MatchEntity;
      groupField?: string;
      items: TestEventGroupItem[];
      earliestTime?: Date;
      latestTime?: Date;
      actions: string[];
      actionSet: Set<string>;
    }
  >();

  for (let i = 0; i < events.length; i++) {
    const event = events[i];
    let entity = extractEntity([event], resolveEntityType);
    let groupField: string | undefined;

    if (entity.type === 'other' && entity.label === 'unknown') {
      const aggGroup = extractAggregateGroupKey(event);
      if (aggGroup) {
        entity = { id: aggGroup.value, label: aggGroup.value, type: 'other', raw: aggGroup.value };
        groupField = aggGroup.field;
      }
    }

    const key = groupField
      ? `agg:${groupField}\0${entity.label}`
      : `${entity.type}\0${entity.label}`;

    const time = extractTestEventTime(event) ?? extractEventTime(event);
    const action = extractAction(event);

    let bucket = byKey.get(key);
    if (!bucket) {
      bucket = {
        entity,
        groupField,
        items: [],
        actions: [],
        actionSet: new Set<string>(),
      };
      byKey.set(key, bucket);
    }

    bucket.items.push({ event, index: i, time, action });
    if (time) {
      if (!bucket.earliestTime || time.getTime() < bucket.earliestTime.getTime()) {
        bucket.earliestTime = time;
      }
      if (!bucket.latestTime || time.getTime() > bucket.latestTime.getTime()) {
        bucket.latestTime = time;
      }
    }
    if (action && !bucket.actionSet.has(action)) {
      bucket.actionSet.add(action);
      bucket.actions.push(action);
    }
  }

  const groups: TestEventGroup[] = Array.from(byKey.entries()).map(([key, bucket]) => {
    let actionSummary: string | undefined;
    if (bucket.actions.length === 1) {
      actionSummary = bucket.actions[0];
    } else if (bucket.actions.length === 2) {
      actionSummary = `${bucket.actions[0]}, ${bucket.actions[1]}`;
    } else if (bucket.actions.length > 2) {
      actionSummary = `${bucket.actions[0]}, ${bucket.actions[1]} (+${bucket.actions.length - 2})`;
    }
    return {
      key,
      entity: bucket.entity,
      groupField: bucket.groupField,
      items: bucket.items,
      count: bucket.items.length,
      earliestTime: bucket.earliestTime,
      latestTime: bucket.latestTime,
      actionSummary,
    };
  });

  groups.sort((a, b) => {
    if (b.count !== a.count) return b.count - a.count;
    const bt = b.latestTime?.getTime() ?? Number.NEGATIVE_INFINITY;
    const at = a.latestTime?.getTime() ?? Number.NEGATIVE_INFINITY;
    if (bt !== at) return bt - at;
    return a.entity.label.localeCompare(b.entity.label);
  });

  return groups;
}

/** Format an inclusive UTC time span concisely for a group header. */
export function formatUtcRange(earliest?: Date, latest?: Date): string {
  const first = earliest ?? latest;
  const last = latest ?? earliest;
  if (!first || !last) return '';
  const firstStr = formatUtc(first);
  const lastStr = formatUtc(last);
  if (!firstStr) return lastStr;
  if (!lastStr || firstStr === lastStr) return firstStr;
  const firstDay = firstStr.slice(0, 10);
  const lastDay = lastStr.slice(0, 10);
  if (firstDay === lastDay) {
    return `${firstDay} ${firstStr.slice(11, 19)} – ${lastStr.slice(11, 19)} UTC`;
  }
  return `${firstStr.slice(5, 16)} – ${lastStr.slice(5, 16)} UTC`;
}
