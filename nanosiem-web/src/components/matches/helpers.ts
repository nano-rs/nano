// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-483 — shared helpers for the per-rule Matches redesign.
// Port of design-ref/shadcn/matches-*.jsx derivation logic against the real
// DetectionMatch API shape. The mockup synthesises rich objects (entity,
// aggregates, isLive); the real API returns only `{ id, detected_at, events }`,
// so the helpers here derive the same view model from raw events.

import type { DetectionMatch, DetectionRule, DailyStat } from '@/lib/api/types';
import { parseUTCTimestamp } from '@/lib/date-utils';
import { schemaFieldCandidates, type SemanticField } from '@/lib/schema-fields';
import {
  formatVendorField,
  isEmptyJsonContainerString,
  isInternalBookkeepingField,
  isPlainObject,
  tryParseJsonStructured,
} from '@/lib/vendor-fields';

export type EntityType = 'user' | 'service' | 'role' | 'host' | 'ip' | 'other';

export type MatchDispositionValue = 'unclassified' | 'true_positive' | 'false_positive' | 'benign';

export interface MatchEntity {
  id: string;
  label: string;
  type: EntityType;
  raw?: string;
}

export interface MatchView {
  id: string;
  raw: DetectionMatch;
  detectedAt: Date;
  severity: string;
  status: string;
  entity: MatchEntity;
  firstSeen: Date;
  lastSeen: Date;
  uniqueIps: number;
  durationMs: number;
  topActionName?: string;
  region?: string;
  /** True when every event in the match is a stats-aggregate row. Drives the
   *  "Aggregate match against {entity}" framing on the detail pane and is
   *  why `topActionName` may be a derived label (e.g. "1,582 denied count"). */
  isAggregate: boolean;
  events: Record<string, unknown>[];
  /** True number of matched events (`event_count`); `events` may hold fewer. */
  eventCount: number;
  /** The stored row holds fewer events than matched (NAN-5736). */
  eventsTruncated: boolean;
  disposition: MatchDispositionValue;
  /** The alert this match generated, when the backend joined one. */
  alertId?: string;
  /** Found by the late-arrival backcheck, not the scheduled run. */
  isBackcheck: boolean;
  /** Geo / ASN context the events carry (aggregate `countries`, OCSF location). */
  countries: string[];
  asns: string[];
  /** One-line summary of an aggregate row (label, or top measures). */
  aggregateHighlight?: string;
}

/**
 * NAN-5300: resolve a dotted field path against an event that may carry it as
 * a FLAT dotted key (`{ "process.name": "x" }`, how matched events arrive from
 * the API), as nested objects (`{ process: { name: "x" } }`), or any mix of the
 * two (`{ metadata: { "product.name": "x" } }`). At each level the longest
 * matching key prefix wins, so the exact flat key is tried before the walk.
 * Returns `undefined` when no shape resolves.
 */
export function resolveEventPath(e: unknown, path: string): unknown {
  const walk = (cur: unknown, parts: string[]): unknown => {
    if (parts.length === 0) return cur;
    if (cur === null || cur === undefined || typeof cur !== 'object' || Array.isArray(cur)) return undefined;
    const obj = cur as Record<string, unknown>;
    for (let i = parts.length; i >= 1; i--) {
      const key = parts.slice(0, i).join('.');
      if (Object.prototype.hasOwnProperty.call(obj, key)) {
        const v = walk(obj[key], parts.slice(i));
        if (v !== undefined) return v;
      }
    }
    return undefined;
  };
  return walk(e, path.split('.'));
}

function stringField(e: Record<string, unknown>, key: string): string | undefined {
  const v = e[key];
  return typeof v === 'string' && v.trim() ? v : undefined;
}

function nestedField(e: Record<string, unknown>, path: string): string | undefined {
  const parts = path.split('.');
  let cur: unknown = e;
  for (const p of parts) {
    if (cur && typeof cur === 'object' && p in (cur as Record<string, unknown>)) {
      cur = (cur as Record<string, unknown>)[p];
    } else {
      return undefined;
    }
  }
  return typeof cur === 'string' && cur.trim() ? cur : undefined;
}

// OCSF promoted columns are dotted (`src_endpoint.ip`). In stats-aggregate match
// rows the group-by key lands as a FLAT dotted string key
// (`{ "src_endpoint.ip": "10.1.2.100" }`), while some raw event shapes nest it
// (`{ src_endpoint: { ip: "…" } }`). Try the flat key first, then nested — so
// aggregate matches (the common case) resolve, without breaking nested shapes.
function ocsfField(e: Record<string, unknown>, key: string): string | undefined {
  return stringField(e, key) || nestedField(e, key);
}

// First non-empty value of any of `concepts` (NAN-4903): the UDM columns of
// every concept first (so UDM rows resolve exactly as before), then `extras`
// (non-UDM aliases), then the OCSF columns — flat dotted keys or nested paths.
// Columns come from the profile-aware field map, not literals.
function conceptField(
  e: Record<string, unknown>,
  concepts: readonly SemanticField[],
  extras: readonly string[] = [],
): string | undefined {
  const cols: string[] = [];
  for (const key of concepts) cols.push(...schemaFieldCandidates('udm', key));
  cols.push(...extras);
  for (const key of concepts) cols.push(...schemaFieldCandidates('ocsf', key));
  for (const col of cols) {
    const v = ocsfField(e, col);
    if (v) return v;
  }
  return undefined;
}

// Backend entity-type vocabulary → the UI's `EntityType`. The server emits
// `ip` / `hostname` / `user` / `email` / `hash` / `domain` / `cloud_account`
// (see `FindingEvent::infer_entity_type`); anything unrecognised — present or
// future — falls to `other`, which still renders the label, just with the
// generic glyph and a free-text pivot.
const ENTITY_TYPE_TOKENS: Record<string, EntityType> = {
  ip: 'ip',
  ipv4: 'ip',
  ipv6: 'ip',
  ip_address: 'ip',
  host: 'host',
  hostname: 'host',
  device: 'host',
  asset: 'host',
  user: 'user',
  username: 'user',
  account: 'user',
  email: 'user',
  identity: 'user',
  role: 'role',
  service: 'service',
};

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
// Hex groups only, and at least two colons — one colon is a `key:value`-ish
// identifier (`add:cafe` is all hex), not an address.
const IPV6 = /^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}$/i;

function isIpValue(v: string): boolean {
  return IPV4.test(v) || IPV6.test(v);
}

// Type an explicit entity value that arrived without a declared type. Unlike
// the backend's equivalent this defaults to `other`, NOT `user`: an untyped
// `WORKSTATION-7` guessed as a user would pivot to `user="WORKSTATION-7"` and
// silently return nothing, where `other` free-text searches and finds it.
function entityTypeFromValue(v: string): EntityType {
  if (isIpValue(v)) return 'ip';
  if (v.includes('@')) return 'user';
  if (v.includes('.')) return 'host';
  return 'other';
}

function entityTypeFromToken(raw: string | undefined): EntityType | undefined {
  if (!raw) return undefined;
  return ENTITY_TYPE_TOKENS[raw.trim().toLowerCase()] ?? 'other';
}

// An explicitly declared subject — a `<value>` + `<value>_type` pair — read
// from either the canonical envelope (`_match_entity`, NAN-2341) or the row's
// own `entity` / `entity_type` columns. Derived datasets project the latter:
// `dataset=risk` rows are `entity`, `entity_type`, `score_24h`, … and carry no
// UDM/OCSF column at all, which is why risk-notable matches rendered as
// `unknown`. Reading the raw pair as well as the envelope keeps this working
// against an API that predates the envelope field.
function declaredEntity(
  e: Record<string, unknown>,
  valueKey: string,
  typeKey: string,
): MatchEntity | undefined {
  const value = stringField(e, valueKey);
  if (!value) return undefined;
  return {
    id: value,
    label: value,
    type: entityTypeFromToken(stringField(e, typeKey)) ?? entityTypeFromValue(value),
    raw: value,
  };
}

const OCSF_USER_FALLBACK_KEYS = [
  'actor.user.email_addr', 'user.email_addr', 'actor.user.uid', 'user.uid',
] as const;

// Entity extraction — a match fires against a grouping key (user, IP, host).
// We don't know which one the rule grouped by without parsing the query, so we
// prefer identity-ish fields first, then fall back to network identifiers.
export function extractEntity(
  events: Record<string, unknown>[],
  resolveEntityType?: (fieldName: string) => string | undefined,
): MatchEntity {
  if (!events || events.length === 0) {
    return { id: 'unknown', label: 'unknown', type: 'other' };
  }
  const e = events[0];

  // A dataset that names its own subject beats every heuristic below.
  const declared = declaredEntity(e, 'entity', 'entity_type');
  if (declared) return declared;

  const arn = nestedField(e, 'user_identity.arn');
  if (arn) {
    const label = arn.split('/').pop() || arn;
    // `assumed-role/` counts: an STS session ARN
    // (`arn:aws:sts::…:assumed-role/Role/session`) never contains `:role/`.
    const isRole = arn.includes(':role/') || arn.includes(':assumed-role/');
    const isService = label.includes('-service') || label.includes('lambda-') || label.includes('ci-');
    return {
      id: arn,
      label,
      type: isRole ? 'role' : isService ? 'service' : 'user',
      raw: arn,
    };
  }

  // NAN-1296: schema-aware classification. When the caller passes the active
  // profile's resolver (useSchemaEntityMap), classify each event key by its
  // entity_type so any promoted entity field (UDM or OCSF, current or future)
  // resolves without a hardcoded list. Priority user > host > ip, matching the
  // fallback below. Falls through to the hardcoded lists if nothing resolves.
  if (resolveEntityType) {
    let user: string | undefined;
    let host: string | undefined;
    let ip: string | undefined;
    for (const [k, v] of Object.entries(e)) {
      if (typeof v !== 'string' || !v.trim()) continue;
      const t = resolveEntityType(k);
      if (t === 'user' && !user) user = v;
      else if (t === 'host' && !host) host = v;
      else if (t === 'ip' && !ip) ip = v;
    }
    if (user) return { id: user, label: user, type: 'user', raw: user };
    if (host) return { id: host, label: host, type: 'host', raw: host };
    if (ip) return { id: ip, label: ip, type: 'ip', raw: ip };
  }

  // Server-resolved subject (NAN-2341). Sits BELOW the schema-aware resolver on
  // purpose: the envelope's own fallbacks are the hardcoded UDM/OCSF lists
  // below, so preferring it earlier would shadow a profile-promoted entity
  // field the resolver knows about and the server doesn't (NAN-1296).
  const envelope = declaredEntity(e, '_match_entity', '_match_entity_type');
  if (envelope) return envelope;

  // NAN-1241/NAN-4903: user > host > ip, each across both profiles' columns.
  // OCSF email / uid identities follow the names — the same order as the
  // Rust envelope's `pick_entity`, so pre-envelope rows grouped by
  // `actor.user.email_addr` resolve the same subject.
  const user = conceptField(e, ['user'])
    || OCSF_USER_FALLBACK_KEYS.map((k) => ocsfField(e, k)).find(Boolean);
  if (user) return { id: user, label: user, type: 'user', raw: user };

  const host = conceptField(e, ['srcHost', 'host', 'destHost'], ['hostname']);
  if (host) return { id: host, label: host, type: 'host', raw: host };

  const ip = conceptField(e, ['srcIp', 'destIp']);
  if (ip) return { id: ip, label: ip, type: 'ip', raw: ip };

  return { id: 'unknown', label: 'unknown', type: 'other' };
}

// Per-event entity label for the timeline lanes. Reuses `extractEntity`'s
// field precedence on a single event so lanes track the rule's grouping entity
// (host / user / ip) rather than assuming a source IP. Returns undefined when
// nothing resolves (rendered as a `—` placeholder lane).
export function eventEntityLabel(
  e: Record<string, unknown>,
  resolveEntityType?: (fieldName: string) => string | undefined,
): string | undefined {
  const ent = extractEntity([e], resolveEntityType);
  return ent.id === 'unknown' && ent.type === 'other' ? undefined : ent.label;
}

// Human noun for an entity type — drives the timeline header ("N hosts") and
// the leaderboard title ("Top users"). Append "s" at the call site to pluralize.
export function entityNoun(type: EntityType): string {
  switch (type) {
    case 'ip':
      return 'source IP';
    case 'host':
      return 'host';
    case 'user':
      return 'user';
    case 'role':
      return 'role';
    case 'service':
      return 'service';
    default:
      return 'entity';
  }
}

// `YYYY-MM-DD[T| ]HH:MM` — gate the aggregate-row scan in `extractEventTime`
// so plain numbers, year strings, and IPs/hostnames don't reach the looser
// `parseUTCTimestamp` and pretend to be timestamps.
const ISO_TIMESTAMP_SHAPE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/;

// Event time — NAN-830 moved this inference server-side. The API injects
// `_match_event_time` on every event in `DetectionMatch.events` so we read
// that directly. The legacy heuristics below stay as a fallback for any
// envelope misses (older deployments, weird shapes the normalizer hasn't
// learned yet) — improvements to the picker should land in the Rust
// `event_envelope` module, not here.
export function extractEventTime(e: Record<string, unknown>): Date | undefined {
  const canonical = stringField(e, '_match_event_time');
  if (canonical) {
    const parsed = parseStringOrEpochTimestamp(canonical);
    if (parsed) return parsed;
  }

  for (const key of DIRECT_TIME_KEYS) {
    const s = stringField(e, key);
    if (s) {
      const parsed = parseStringOrEpochTimestamp(s);
      if (parsed) return parsed;
    }
    const d = epochToDate(e[key]);
    if (d) return d;
  }

  // Numeric epochs — `min(time) as first_seen` over OCSF `time` (epoch ms)
  // yields integers. Matches stored before the envelope learned this carry
  // no `_match_event_time`, so read them here too.
  for (const key of EPOCH_TIME_KEYS) {
    const d = epochToDate(e[key]);
    if (d) return d;
  }

  let best: Date | undefined;
  for (const [k, v] of Object.entries(e)) {
    if (k.startsWith('_')) continue;
    if (typeof v !== 'string' || !ISO_TIMESTAMP_SHAPE.test(v)) continue;
    const d = parseUTCTimestamp(v);
    if (!d || Number.isNaN(d.getTime())) continue;
    if (!best || d.getTime() > best.getTime()) best = d;
  }
  if (best) return best;

  // An aggregate row with no time column: the end of its detection window
  // bounds when the grouped events happened. Never `_nano_detected_at`.
  if (isAggregateRow(e)) return epochToDate(e._nano_window_end_ms);
  return undefined;
}

const DIRECT_TIME_KEYS = [
  'timestamp', 'time', 'time_dt', 'event_time_ms', 'event_time',
  'eventTime', 'ingest_time', '_time', '_last_seen', '_first_seen', 'last_seen', 'first_seen',
] as const;

const EPOCH_TIME_KEYS = [
  'timestamp', 'time', 'event_time_ms', 'event_time', 'eventTime', 'ingest_time', '_time',
  '_last_seen', '_first_seen', 'last_seen', 'first_seen',
] as const;

export function parseStringOrEpochTimestamp(s: string): Date | undefined {
  const trimmed = s.trim();
  if (/^\d+$/.test(trimmed)) {
    return epochToDate(Number(trimmed));
  }
  const d = parseUTCTimestamp(trimmed);
  return d && !Number.isNaN(d.getTime()) ? d : undefined;
}

// Plausible epochs, 2000-01-01 .. 2100-01-01 — the same bounds as the Rust
// envelope. Anything outside both (a count like `170`, a zeroed `0`) is not
// a timestamp.
const EPOCH_MS_MIN = 946_684_800_000;
const EPOCH_MS_MAX = 4_102_444_800_000;
const EPOCH_S_MIN = 946_684_800;
const EPOCH_S_MAX = 4_102_444_800;

/** A numeric epoch (ms or s) as a Date; `undefined` for anything else. */
export function epochToDate(v: unknown): Date | undefined {
  if (typeof v !== 'number' || !Number.isFinite(v) || !Number.isInteger(v)) return undefined;
  if (v >= EPOCH_MS_MIN && v <= EPOCH_MS_MAX) return new Date(v);
  if (v >= EPOCH_S_MIN && v <= EPOCH_S_MAX) return new Date(v * 1000);
  return undefined;
}

// Raw time columns the row's timestamp cell already shows.
const PREVIEW_SKIP_KEYS = new Set([
  'first_seen', 'last_seen', 'timestamp', 'time', 'time_dt', 'event_time_ms', 'event_time',
  'eventTime', 'ingest_time', 'message',
]);
// Raw spill/envelope container blobs that should never dump raw JSON into a
// single-line row preview header (scalar dotted columns like
// `unmapped.gcp_resource_type` still render via `<FieldName>`).
const RAW_CONTAINER_KEYS = new Set(['unmapped', 'ext', 'event']);
const PREVIEW_VALUE_MAX = 200;

function isRawContainerBlob(v: unknown): boolean {
  if (isPlainObject(v)) return true;
  if (Array.isArray(v) && v.length > 0 && v.every(isPlainObject)) return true;
  const parsed = tryParseJsonStructured(v);
  return parsed?.kind === 'object' || parsed?.kind === 'object-array';
}

function compactPreviewValue(v: unknown): string | undefined {
  if (v === null || v === undefined) return undefined;
  if (v instanceof Date) {
    return Number.isNaN(v.getTime()) ? undefined : v.toISOString();
  }
  if (Array.isArray(v)) {
    const items: string[] = [];
    for (const x of v) {
      if (x === null || x === undefined) continue;
      if (x instanceof Date) {
        if (!Number.isNaN(x.getTime())) items.push(x.toISOString());
        continue;
      }
      if (isPlainObject(x)) {
        if (Object.keys(x).length > 0) items.push(JSON.stringify(x));
        continue;
      }
      if (typeof x === 'object') {
        const s = String(x);
        if (s.trim()) items.push(s);
        continue;
      }
      const s = String(x);
      if (!s.trim() || isEmptyJsonContainerString(s)) continue;
      items.push(s);
    }
    if (items.length === 0) return undefined;
    const head = items.slice(0, 2).join(', ');
    return items.length > 2 ? `${head} (+${items.length - 2})` : head;
  }
  if (isPlainObject(v)) {
    if (Object.keys(v).length === 0) return undefined;
    return JSON.stringify(v);
  }
  if (typeof v === 'object') {
    const s = String(v);
    return s.trim() ? s : undefined;
  }
  const s = String(v);
  if (!s.trim() || isEmptyJsonContainerString(s)) return undefined;
  return s;
}

/**
 * Preview fill for rows the standard preview walk leaves sparse —
 * typically `stats … by …` aggregates whose columns are user aliases
 * (`denied_ops`, `operations`, …). Callers use it when the standard walk
 * found nothing, or to top up an aggregate row whose group-by key was the
 * only standard column (`src_endpoint.ip` alone), so raw events keep their
 * preview unchanged.
 *
 * Takes up to `max` non-system (`_`-prefixed), non-empty fields not already
 * in `exclude`, scalars first (counts and strings), then arrays, then
 * objects; insertion order within each tier. Raw time columns are skipped:
 * the timestamp cell shows them.
 */
export function aggregatePreviewPairs(
  e: Record<string, unknown>,
  max: number,
  exclude: ReadonlySet<string> = new Set(),
): Array<[string, string]> {
  if (max <= 0) return [];
  const tiers: Array<Array<[string, string]>> = [[], [], []];
  for (const [k, v] of Object.entries(e)) {
    if (
      k.startsWith('_') ||
      PREVIEW_SKIP_KEYS.has(k) ||
      exclude.has(k) ||
      isInternalBookkeepingField(k)
    ) continue;
    if (RAW_CONTAINER_KEYS.has(k) && isRawContainerBlob(v)) continue;
    const text = compactPreviewValue(v);
    if (!text) continue;
    const tier = Array.isArray(v) ? 1 : isPlainObject(v) ? 2 : 0;
    const bounded = text.length > PREVIEW_VALUE_MAX ? `${text.slice(0, PREVIEW_VALUE_MAX)}…` : text;
    tiers[tier].push([k, bounded]);
  }
  return tiers.flat().slice(0, max);
}

/**
 * Shared preview rule for the Matches EventViewer and the rule-editor
 * TestDrawer: keep the standard `pairs`, and fill the remaining slots (up to
 * `max`) from the row's own columns when the walk found nothing, or when the
 * row is an aggregate whose standard columns left slots empty.
 */
export function topUpPreviewPairs(
  e: Record<string, unknown>,
  pairs: Array<[string, string]>,
  max: number,
): Array<[string, string]> {
  if (pairs.length >= max) return pairs;
  if (pairs.length > 0 && !isAggregateRow(e)) return pairs;
  const have = new Set(pairs.map(([k]) => k));
  return [...pairs, ...aggregatePreviewPairs(e, max - pairs.length, have)];
}

// IP accessor — source IP (UDM `src_ip` / OCSF `src_endpoint.ip`) first, then
// CloudTrail's sourceIPAddress, then the destination IP (flat-dotted keys in
// aggregate rows) so OCSF matches count source IPs too (NAN-1287).
export function extractIp(e: Record<string, unknown>): string | undefined {
  return conceptField(e, ['srcIp'])
    || stringField(e, 'sourceIPAddress')
    || conceptField(e, ['destIp'])
    // A declared IP-typed subject is an IP (NAN-2341) — without this, risk
    // matches over IP entities counted "0 IPs" while displaying one per row.
    || declaredIp(e, 'entity', 'entity_type')
    || declaredIp(e, '_match_entity', '_match_entity_type');
}

// The declared entity, but only when it is actually an IP — a declared type of
// `ip` OR (absent a declared type) a value shaped like one.
function declaredIp(
  e: Record<string, unknown>,
  valueKey: string,
  typeKey: string,
): string | undefined {
  const value = stringField(e, valueKey);
  if (!value) return undefined;
  const declared = stringField(e, typeKey);
  const isIp = declared ? entityTypeFromToken(declared) === 'ip' : isIpValue(value);
  return isIp ? value : undefined;
}

// Aggregate columns that hold a list of addresses (`values(src_endpoint.ip) as source_ips`).
const IP_LIST_KEYS = ['source_ips', 'src_ips', 'ips'] as const;

/**
 * Every distinct IP the events name: source and destination (both profiles),
 * CloudTrail's `sourceIPAddress`, an IP-shaped envelope subject, and aggregate
 * IP-list columns. Drives the hero's "Unique IPs" and `MatchView.uniqueIps`.
 */
export function extractAllIps(events: Record<string, unknown>[]): string[] {
  const out = new Set<string>();
  const add = (v: unknown) => {
    if (typeof v !== 'string') return;
    const t = v.trim();
    if (t && isIpValue(t)) out.add(t);
  };
  for (const e of events) {
    add(conceptField(e, ['srcIp']));
    add(conceptField(e, ['destIp']));
    add(stringField(e, 'sourceIPAddress'));
    add(declaredIp(e, 'entity', 'entity_type'));
    add(declaredIp(e, '_match_entity', '_match_entity_type'));
    for (const key of IP_LIST_KEYS) {
      const v = resolveEventPath(e, key);
      if (Array.isArray(v)) v.forEach(add);
      else add(v);
    }
  }
  return [...out];
}

// Aggregate detection — NAN-830 moved this server-side via `_match_kind`.
// The local heuristic is now belt-and-suspenders for envelope misses.
export function isAggregateRow(e: Record<string, unknown>): boolean {
  if (e._match_kind === 'aggregate') return true;
  if (e._match_kind === 'raw' || e._match_kind === 'sequence') return false;
  if (typeof e._first_seen === 'string' || typeof e._last_seen === 'string') return true;
  if (typeof e.first_seen === 'string' && typeof e.last_seen === 'string') return true;
  if (epochToDate(e._first_seen) || epochToDate(e._last_seen)) return true;
  if (epochToDate(e.first_seen) && epochToDate(e.last_seen)) return true;
  if (typeof e.actions_attempted === 'string') return true;
  return false;
}

// Derive a human label for a stats-aggregate row. Aggregates don't carry
// `eventName` / `action` / etc., so the existing extractAction returns
// undefined and the UI renders `—`. Prefer a user-aliased summary string
// (e.g. comma-separated action list), then fall back to the largest numeric
// `*_count` field as a `"<n> <field>"` summary, then a generic label.
function aggregateLabel(e: Record<string, unknown>): string | undefined {
  if (!isAggregateRow(e)) return undefined;

  const summary = stringField(e, 'actions_attempted')
    || stringField(e, 'action_summary')
    || stringField(e, 'top_action');
  if (summary) return summary;

  let bestCount = -Infinity;
  let bestKey: string | undefined;
  for (const [k, v] of Object.entries(e)) {
    if (k.startsWith('_')) continue;
    if (typeof v !== 'number' || !Number.isFinite(v)) continue;
    if (!/(^count$|_count$)/.test(k)) continue;
    if (v > bestCount) {
      bestCount = v;
      bestKey = k;
    }
  }
  if (bestKey) return `${bestCount.toLocaleString()} ${bestKey.replace(/_/g, ' ')}`;

  return undefined;
}

export function extractAction(e: Record<string, unknown>): string | undefined {
  // Server-injected canonical label (NAN-830) wins — improvements live in
  // the Rust `event_envelope` module so we stop chasing rule shapes here.
  const canonical = stringField(e, '_match_event_label');
  if (canonical) return canonical;

  return stringField(e, 'eventName')
    || stringField(e, 'event_type')
    || stringField(e, 'action')
    || stringField(e, 'event_id')
    // OCSF raw events: `activity` (Launch/Logon/Get…) or the CloudTrail-style
    // `api.operation` (DeleteBucket…) before the aggregate fallback (NAN-1287).
    || stringField(e, 'activity')
    || ocsfField(e, 'api.operation')
    || aggregateLabel(e)
    // OCSF raw events without an operation: the most specific "what".
    || ocsfField(e, 'process.name')
    || ocsfField(e, 'query.hostname')
    || ocsfField(e, 'http_request.url.path')
    || ocsfField(e, 'activity_name')
    || ocsfField(e, 'class_name')
    || ocsfField(e, 'metadata.log_source')
    || (isAggregateRow(e) ? 'stats aggregate' : undefined);
}

export function extractRegion(e: Record<string, unknown>): string | undefined {
  return stringField(e, 'awsRegion')
    || stringField(e, 'region')
    || stringField(e, 'enriched_src_country')
    // OCSF: cloud region, then the geo-enriched source country (NAN-1287).
    || ocsfField(e, 'cloud.region')
    || ocsfField(e, 'src_endpoint.location.country');
}

// Event ingest time — when the detection engine fired (as opposed to when the
// log itself was generated). Prefers `_nano_detected_at` (injected by the
// detection engine), falls back to ingest timestamps.
export function extractIngestTime(e: Record<string, unknown>): Date | undefined {
  const ts = stringField(e, '_nano_detected_at')
    || stringField(e, 'ingest_time')
    || stringField(e, 'ingestTime')
    || stringField(e, '_ingest_time');
  return ts ? parseUTCTimestamp(ts) : undefined;
}

export type LatencyLevel = 'fast' | 'moderate' | 'slow';
export interface Latency {
  ms: number;
  level: LatencyLevel;
  formatted: string;
}

export function formatLatency(ms: number): string {
  const mins = Math.abs(ms) / 60000;
  if (mins < 1) return `${Math.round(Math.abs(ms) / 1000)}s`;
  if (mins < 60) return `${Math.round(mins)}m`;
  if (mins < 1440) {
    const h = Math.floor(mins / 60);
    const m = Math.round(mins % 60);
    return m > 0 ? `${h}h ${m}m` : `${h}h`;
  }
  const d = Math.floor(mins / 1440);
  const h = Math.round((mins % 1440) / 60);
  return h > 0 ? `${d}d ${h}h` : `${d}d`;
}

// Latency thresholds — matches the old DetectionMatches page: fast <5m, moderate <15m, else slow.
export function classifyLatency(ms: number): LatencyLevel {
  const mins = Math.abs(ms) / 60000;
  if (mins <= 5) return 'fast';
  if (mins <= 15) return 'moderate';
  return 'slow';
}

// Compute per-event latency: event timestamp → detection/ingest timestamp.
// Falls back to the match's detectedAt when _nano_detected_at isn't present.
export function eventLatency(event: Record<string, unknown>, matchDetectedAt: Date): Latency | null {
  const eventTs = extractEventTime(event);
  if (!eventTs) return null;
  const detectionTs = extractIngestTime(event) || matchDetectedAt;
  const ms = detectionTs.getTime() - eventTs.getTime();
  return { ms, level: classifyLatency(ms), formatted: formatLatency(ms) };
}

// Mean time to detect — average of all available event-level latencies within
// the passed match views. Returns null when no event had parseable timestamps.
export function meanTimeToDetect(views: MatchView[]): Latency | null {
  const samples: number[] = [];
  for (const v of views) {
    for (const e of v.events) {
      const l = eventLatency(e, v.detectedAt);
      if (l && Number.isFinite(l.ms) && l.ms >= 0) samples.push(l.ms);
    }
  }
  if (samples.length === 0) return null;
  const avg = samples.reduce((a, b) => a + b, 0) / samples.length;
  return { ms: avg, level: classifyLatency(avg), formatted: formatLatency(avg) };
}

// Explicit aggregate span bounds — `min(time) as first_seen` / `max(time) as
// last_seen` (ISO string or numeric epoch). The detection window bounds are
// the fallback when a row carries neither.
const SPAN_START_KEYS = ['first_seen', '_first_seen'] as const;
const SPAN_END_KEYS = ['last_seen', '_last_seen'] as const;

function timeValue(v: unknown): Date | undefined {
  if (typeof v === 'string' && v.trim()) {
    const d = parseUTCTimestamp(v);
    return d && !Number.isNaN(d.getTime()) ? d : undefined;
  }
  return epochToDate(v);
}

/** Every time an event bounds: its event time plus aggregate span bounds. */
function eventSpanTimes(e: Record<string, unknown>): Date[] {
  const out: Date[] = [];
  const t = extractEventTime(e);
  if (t) out.push(t);
  if (!isAggregateRow(e)) return out;
  let explicit = false;
  for (const key of [...SPAN_START_KEYS, ...SPAN_END_KEYS]) {
    const d = timeValue(e[key]);
    if (d) { out.push(d); explicit = true; }
  }
  if (!explicit) {
    for (const key of ['_nano_window_start_ms', '_nano_window_end_ms']) {
      const d = epochToDate(e[key]);
      if (d) out.push(d);
    }
  }
  return out;
}

const COUNTRY_KEYS = ['countries', 'country', 'src_endpoint.location.country'] as const;
const ASN_KEYS = ['asns', 'asn', 'src_endpoint.autonomous_system.name', 'src_endpoint.autonomous_system.number'] as const;

function collectValues(events: Record<string, unknown>[], keys: readonly string[]): string[] {
  const out = new Set<string>();
  const add = (v: unknown) => {
    if (typeof v === 'number' && Number.isFinite(v)) out.add(String(v));
    else if (typeof v === 'string' && v.trim() && v.trim() !== '-') out.add(v.trim());
  };
  for (const e of events) {
    for (const key of keys) {
      const v = resolveEventPath(e, key);
      if (Array.isArray(v)) v.forEach(add);
      else add(v);
    }
  }
  return [...out];
}

function aggregateSummary(
  e: Record<string, unknown>,
  entity: MatchEntity,
  isOcsf = true,
): string | undefined {
  const label = stringField(e, '_match_event_label');
  if (label) return label;
  const exclude = new Set<string>();
  for (const [k, v] of Object.entries(e)) {
    if (typeof v === 'string' && entity.raw && v === entity.raw) exclude.add(k);
  }
  const pairs = aggregatePreviewPairs(e, 3, exclude);
  if (pairs.length === 0) return undefined;
  return pairs
    .map(([k, v]) => `${formatVendorField(k, { isOcsf }).displayName} ${v}`)
    .join(' · ');
}

export function buildMatchView(
  m: DetectionMatch,
  resolveEntityType?: (fieldName: string) => string | undefined,
  isOcsf = true,
): MatchView {
  const detectedAt = parseUTCTimestamp(m.detected_at);
  const events = m.events || [];

  const times: number[] = [];
  const actionCounts = new Map<string, number>();
  let region: string | undefined;

  for (const e of events) {
    for (const d of eventSpanTimes(e)) times.push(d.getTime());
    const action = extractAction(e);
    if (action) actionCounts.set(action, (actionCounts.get(action) || 0) + 1);
    if (!region) region = extractRegion(e);
  }

  const firstSeen = times.length ? new Date(Math.min(...times)) : detectedAt;
  const lastSeen = times.length ? new Date(Math.max(...times)) : detectedAt;

  let topActionName: string | undefined;
  let topCount = 0;
  for (const [a, c] of actionCounts) {
    if (c > topCount) { topCount = c; topActionName = a; }
  }

  const isAggregate = events.length > 0 && events.every(isAggregateRow);
  const entity = extractEntity(events, resolveEntityType);
  const eventCount = typeof m.event_count === 'number' && m.event_count > 0 ? m.event_count : events.length;

  return {
    id: m.id,
    raw: m,
    detectedAt,
    severity: m.severity,
    status: m.status,
    entity,
    firstSeen,
    lastSeen,
    uniqueIps: extractAllIps(events).length,
    durationMs: Math.max(0, lastSeen.getTime() - firstSeen.getTime()),
    topActionName,
    region,
    isAggregate,
    events,
    eventCount,
    eventsTruncated: Boolean(m.events_truncated),
    disposition: m.disposition ?? 'unclassified',
    alertId: m.alert_id || undefined,
    isBackcheck: events.some((e) => e._nano_late_arrival_backcheck === true),
    countries: collectValues(events, COUNTRY_KEYS),
    asns: collectValues(events, ASN_KEYS),
    aggregateHighlight: isAggregate && events[0] ? aggregateSummary(events[0], entity, isOcsf) : undefined,
  };
}

/** Human label for a disposition value. */
export const DISPOSITION_LABELS: Record<MatchDispositionValue, string> = {
  unclassified: 'Unclassified',
  true_positive: 'True positive',
  false_positive: 'False positive',
  benign: 'Benign',
};

/** `YYYY-MM-DD HH:MM:SS UTC` */
export function utcStamp(d: Date): string {
  return `${d.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

/** Event window as `YYYY-MM-DD HH:MM:SS → HH:MM:SS UTC` (one stamp when instant). */
export function eventWindowLabel(first: Date, last: Date): string {
  const a = first.toISOString().replace('T', ' ').slice(0, 19);
  if (last.getTime() - first.getTime() < 1000) return `${a} UTC`;
  const sameDay = first.toISOString().slice(0, 10) === last.toISOString().slice(0, 10);
  const b = sameDay ? last.toISOString().slice(11, 19) : last.toISOString().replace('T', ' ').slice(0, 19);
  return `${a} → ${b} UTC`;
}

/**
 * Matches per UTC hour today. Prefers the backend's `hourly_today`; without it
 * buckets the loaded views detected today (UTC) — a lower bound when paged.
 */
export function hourlyTodayCounts(views: MatchView[], hourlyToday?: number[], now: Date = new Date()): number[] {
  if (Array.isArray(hourlyToday) && hourlyToday.length === 24) return hourlyToday.map((n) => (Number.isFinite(n) ? n : 0));
  const out = Array(24).fill(0) as number[];
  const day = now.toISOString().slice(0, 10);
  for (const v of views) {
    const t = v.detectedAt;
    if (Number.isNaN(t.getTime()) || t.toISOString().slice(0, 10) !== day) continue;
    out[t.getUTCHours()] += 1;
  }
  return out;
}

// Action frequency — sorted top N for the detail pane's "Top attempted actions".
export function topActions(events: Record<string, unknown>[], n = 8): Array<[string, number]> {
  const m = new Map<string, number>();
  for (const e of events) {
    const a = extractAction(e);
    if (!a) continue;
    m.set(a, (m.get(a) || 0) + 1);
  }
  return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
}

// 28-day heat strip — aligns per-rule daily stats onto the last N days.
export function buildActivity28(stats: DailyStat[] | undefined, todayCount: number, days = 28): number[] {
  const byDate = new Map(stats?.map((s) => [s.date, s.match_count]) || []);
  const today = new Date();
  const todayStr = today.toISOString().split('T')[0];
  const out: number[] = [];
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(today);
    d.setDate(d.getDate() - i);
    const iso = d.toISOString().split('T')[0];
    out.push(iso === todayStr ? todayCount : byDate.get(iso) || 0);
  }
  return out;
}

// MITRE helpers — reuse the primaryTactic logic from rules/helpers.ts would
// create a circular-ish dep; duplicate the tiny slug → label conversion.
export function primaryTactic(rule: DetectionRule | null | undefined): string | undefined {
  const raw = rule?.mitre_tactics?.[0];
  if (!raw) return undefined;
  if (raw.includes('-') || raw === raw.toLowerCase()) {
    return raw
      .split(/[-_\s]+/)
      .map((w) => (w ? w[0].toUpperCase() + w.slice(1) : w))
      .join(' ');
  }
  return raw;
}

export function primaryTechnique(rule: DetectionRule | null | undefined): string | undefined {
  return rule?.mitre_techniques?.[0];
}

export type SeverityKey = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEV_META: Record<SeverityKey, { color: string; label: string }> = {
  critical: { color: 'oklch(62% 0.22 18)',  label: 'Critical' },
  high:     { color: 'oklch(72% 0.18 28)',  label: 'High' },
  medium:   { color: 'oklch(78% 0.15 70)',  label: 'Medium' },
  low:      { color: 'oklch(82% 0.10 220)', label: 'Low' },
  info:     { color: 'oklch(72% 0.04 250)', label: 'Info' },
};

export function normalizeSeverity(raw: string): SeverityKey {
  if (raw === 'informational') return 'info';
  if (raw === 'critical' || raw === 'high' || raw === 'medium' || raw === 'low' || raw === 'info') {
    return raw;
  }
  return 'info';
}

// Time formatters — absTime is HH:MM:SS UTC; relTime is "5m ago" style.
export function absTime(d: Date): string {
  const h = String(d.getUTCHours()).padStart(2, '0');
  const m = String(d.getUTCMinutes()).padStart(2, '0');
  const s = String(d.getUTCSeconds()).padStart(2, '0');
  return `${h}:${m}:${s}`;
}

export function relTime(d: Date, now: Date = new Date()): string {
  const sec = Math.floor((now.getTime() - d.getTime()) / 1000);
  if (sec < 0) return 'just now';
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return `${Math.floor(sec / 86400)}d ago`;
}
