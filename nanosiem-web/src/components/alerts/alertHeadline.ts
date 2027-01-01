// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6164 — pure presentation helpers for Alerts, Alert Detail, and Rule Matches.
//
// Derives concise event-first headlines from real OCSF fields (never fabricating
// data), extracts 4-6 high-signal facts for the event class, folds repeated
// alerts within a status band, formats owners consistently across list & detail,
// and translates rule schedules into plain English.

import type { Alert, DetectionRule } from '@/lib/api/types';
import { alertAssigneeLabel } from '@/lib/alert-assignee';
import {
  extractEntity,
  extractEventTime,
  isAggregateRow,
  resolveEventPath,
} from '@/components/matches/helpers';
import { parseMonitorAlert } from './monitorAlert';
import {
  isEmptyJsonContainerString,
  isInternalBookkeepingField,
  isPlainObject,
} from '@/lib/vendor-fields';

export type HeadlineAlertInput = Pick<
  Alert,
  'rule_name' | 'kind' | 'matched_events' | 'matched_event_count'
> & {
  id?: string;
  source_id?: string;
  source_types?: string[];
  severity?: Alert['severity'];
  status?: Alert['status'];
  created_at?: string;
  headline?: string;
  summary?: string;
  title?: string;
  /** Optional enriched hunt title (from `GET /api/hunts/leads/:id`) for hunt findings. */
  hunt_title?: string;
  /** Optional entity value (e.g. from hunt lead or alert payload). */
  entity_value?: string;
};

export type AlertFactEntityType =
  | 'user'
  | 'role'
  | 'email'
  | 'host'
  | 'ip'
  | 'process'
  | 'domain'
  | 'file'
  | 'hash'
  | 'url'
  | 'cloud_account';

export interface AlertFact {
  label: string;
  value: string;
  multiline?: boolean;
  field?: string;
  entityType?: AlertFactEntityType;
}

const SAFE_HUNT_LEAD_ID_RE = /^lead_[0-9a-zA-Z_-]{1,64}$/;
const UUID_VALUE_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IPV4_EXACT_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const IPV6_HEXTET_RE = /^[0-9a-f]{1,4}$/i;

/**
 * Strict RFC 4291 IPv6 literal validation (including IPv4-mapped forms like
 * `::ffff:10.10.1.20`). Rejects wall-clock times (`12:34:56`), MAC addresses
 * (`aa:bb:cc:dd:ee:ff`), `:::`, and multiple `::` compressions (`1::2::3`).
 */
export function isExactIpv6Literal(raw: string): boolean {
  const s = raw.trim();
  if (!s || !s.includes(':') || s.includes(':::')) return false;
  if (!/^[0-9a-f:.]+$/i.test(s)) return false;

  const halves = s.split('::');
  if (halves.length > 2) return false;

  const isCompressed = halves.length === 2;
  const parseSide = (part: string, allowIpv4Tail: boolean): number | null => {
    if (part === '') return 0;
    const segments = part.split(':');
    let groupCount = 0;
    for (let i = 0; i < segments.length; i++) {
      const seg = segments[i];
      if (!seg) return null;
      if (seg.includes('.')) {
        if (!allowIpv4Tail || i !== segments.length - 1 || !IPV4_EXACT_RE.test(seg)) {
          return null;
        }
        groupCount += 2;
      } else if (IPV6_HEXTET_RE.test(seg)) {
        groupCount += 1;
      } else {
        return null;
      }
    }
    return groupCount;
  };

  if (isCompressed) {
    const left = parseSide(halves[0], false);
    const right = parseSide(halves[1], true);
    if (left === null || right === null) return false;
    // `::` must elide at least one 16-bit group, so explicit groups must be <= 7.
    return left + right <= 7;
  }

  const total = parseSide(halves[0], true);
  return total === 8;
}

/**
 * True for internal engine/hunt/match bookkeeping keys (`_hunt_*`, `_match_*`,
 * `_nano_*`, any leading-underscore segment, or `origin_source_types*`) that
 * must stay out of analyst facts, tables, and field lists (while remaining in Raw JSON).
 */
export function isHiddenInternalKey(rawKey: string): boolean {
  if (!rawKey) return true;
  if (isInternalBookkeepingField(rawKey)) return true;
  if (rawKey.startsWith('_')) return true;
  for (const segment of rawKey.split('.')) {
    if (segment.startsWith('_')) return true;
  }
  return false;
}

/** True when an alert originated from the Hunts escalation pipeline. */
export function isHuntFindingAlert(
  alert: Pick<HeadlineAlertInput, 'kind' | 'source_id'> | null | undefined,
): boolean {
  if (!alert) return false;
  if (alert.kind === 'hunt_finding') return true;
  const sid = typeof alert.source_id === 'string' ? alert.source_id.trim() : '';
  return SAFE_HUNT_LEAD_ID_RE.test(sid);
}

/**
 * Resolve and validate the originating hunt lead TypeID (`lead_...`) for a hunt
 * finding alert. Rejects unsafe path characters so callers can safely link to
 * `/hunts/leads/${encodeURIComponent(leadId)}`.
 */
export function resolveHuntLeadId(
  alert: Partial<Pick<HeadlineAlertInput, 'kind' | 'source_id' | 'matched_events'>> | null | undefined,
): string | null {
  if (!alert) return null;
  const sid = typeof alert.source_id === 'string' ? alert.source_id.trim() : '';
  if (SAFE_HUNT_LEAD_ID_RE.test(sid)) return sid;
  if (alert.kind === 'hunt_finding' && Array.isArray(alert.matched_events)) {
    for (const ev of alert.matched_events) {
      if (!ev || typeof ev !== 'object') continue;
      for (const key of ['lead_id', '_hunt_lead_id'] as const) {
        const candidate = (ev as Record<string, unknown>)[key];
        if (typeof candidate === 'string' && SAFE_HUNT_LEAD_ID_RE.test(candidate.trim())) {
          return candidate.trim();
        }
      }
    }
  }
  return null;
}

/** True when a trimmed value is solely an IPv4 or IPv6 literal. */
export function isExactIpLiteral(raw: string): boolean {
  const s = raw.trim();
  return IPV4_EXACT_RE.test(s) || isExactIpv6Literal(s);
}

export interface AlertOwnerDisplay {
  /** Label shown on Alert Detail (e.g. "Dan Lussier" or "Unassigned"). */
  detailLabel: string;
  /** Label shown on Alerts list (e.g. "You", "Dan Lussier", or "Unassigned"). */
  listLabel: string;
  isAssigned: boolean;
  isCurrentUser: boolean;
}

export interface CurrentUserRef {
  id?: string;
  name?: string;
  email?: string;
}

export interface FoldedAlertRow<T extends Alert = Alert> {
  /** Stable key for React list rendering. */
  key: string;
  /** Representative alert opened when clicking the row. */
  lead: T;
  /** All alerts folded into this row (length >= 1). */
  alerts: T[];
  /** All alert IDs represented by this row (for checkbox + bulk actions). */
  alertIds: string[];
  /** Number of alerts folded into this row. */
  count: number;
  /** Event-first headline derived from the lead alert. */
  headline: string;
  /** Secondary mono rule/kind label. */
  secondaryLabel: string;
  /** Primary entity string resolved from the lead alert. */
  primaryEntity: string;
  /** Event count of the lead alert (matches the headline). */
  eventCount: number;
  /** First linked case ID among the folded alerts, if any. */
  caseId?: string;
  /** Linked case number when available. */
  caseNumber?: number;
}

export interface AlertStatusGroup<T extends Alert = Alert> {
  id: 'new' | 'acknowledged' | 'closed';
  label: string;
  rows: FoldedAlertRow<T>[];
  /** Total individual alerts represented in this group. */
  alertCount: number;
}

export const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
  info: 4,
};

const KNOWN_ACRONYMS: Record<string, string> = {
  aws: 'AWS',
  iam: 'IAM',
  s3: 'S3',
  ec2: 'EC2',
  eks: 'EKS',
  ecs: 'ECS',
  kms: 'KMS',
  sts: 'STS',
  vpc: 'VPC',
  gcp: 'GCP',
  ssh: 'SSH',
  rdp: 'RDP',
  dns: 'DNS',
  http: 'HTTP',
  https: 'HTTPS',
  tls: 'TLS',
  ssl: 'SSL',
  sql: 'SQL',
  ip: 'IP',
  ips: 'IPs',
  mfa: 'MFA',
  sso: 'SSO',
  oidc: 'OIDC',
  saml: 'SAML',
  suid: 'SUID',
  sgid: 'SGID',
  k8s: 'K8s',
  api: 'API',
  url: 'URL',
  ioc: 'IOC',
  iocs: 'IOCs',
  smb: 'SMB',
  ldap: 'LDAP',
  ad: 'AD',
  uac: 'UAC',
  okta: 'Okta',
  cloudtrail: 'CloudTrail',
  windows: 'Windows',
  linux: 'Linux',
  macos: 'macOS',
  powershell: 'PowerShell',
  github: 'GitHub',
  azure: 'Azure',
  entra: 'Entra',
  entraid: 'Entra ID',
};

const EXPLICIT_HEADLINE_KEYS = [
  'headline',
  'alert_headline',
  '_match_headline',
  'summary',
  'title',
] as const;

const USER_PATHS = [
  'actor.user.name',
  'user.name',
  'actor.user.email_addr',
  'user.email_addr',
  'actor.user.uid',
  'user.uid',
  'actor_user',
  'user',
  'user_identity.arn',
] as const;

const ROLE_PATHS = [
  'assumed_role',
  'actor.session.issuer',
  'actor.user.type',
  'role',
] as const;

const HOST_PATHS = [
  'device.hostname',
  'src_endpoint.hostname',
  'host',
  'hostname',
  'src_host',
] as const;

const SRC_IP_PATHS = [
  'src_endpoint.ip',
  'src_ip',
  'sourceIPAddress',
] as const;

const DST_HOST_PATHS = [
  'dst_endpoint.hostname',
  'dest_host',
] as const;

const DST_IP_PATHS = [
  'dst_endpoint.ip',
  'dest_ip',
] as const;

const ACTION_PATHS = [
  'api.operation',
  'api_operation',
  'eventName',
  'actions_attempted',
  'activity_name',
  'activity',
] as const;

const PROCESS_PATHS = [
  'process.name',
  'process_name',
] as const;

const CMD_PATHS = [
  'process.cmd_line',
  'command_line',
] as const;

const SECRET_PATHS = [
  'secret',
  'secrets',
  'secret_id',
  'secret_name',
  'api.request.data.secretId',
  'api.request.data.secret_id',
] as const;

const RESOURCE_PATHS = [
  'resource',
  'resources',
  'resource_name',
  'bucket',
  'bucket_name',
  'cloud.resource.name',
  'resources.name',
] as const;

const FILE_PATHS = [
  'file.path',
  'file.name',
] as const;

const URL_PATHS = [
  'http_request.url.url_string',
  'url.url_string',
  'http_request.url.hostname',
  'query.hostname',
] as const;

const ERROR_PATHS = [
  'api.response.error',
  'api.response.error_message',
  'api.response.message',
  'errorCode',
  'error_code',
  'error',
  'status_detail',
] as const;

const SOURCE_PATHS = [
  'metadata.log_source',
  'source_type',
  'metadata.product.name',
] as const;

const SKIP_AGGREGATE_FACT_KEYS = new Set([
  'id',
  'event_id',
  'event_uid',
  'uuid',
  'canonical_event_id',
  'metadata.uid',
  'alert_id',
  'rule_id',
  'source_id',
  'case_id',
  'tenant_id',
  'org_id',
  'time',
  'timestamp',
  'time_dt',
  'event_time',
  'event_time_ms',
  'eventTime',
  'ingest_time',
  'first_seen',
  'last_seen',
  'class_uid',
  'category_uid',
  'activity_id',
  'type_uid',
  'status_id',
  'disposition_id',
  'action_id',
  'severity_id',
  'message',
  'raw_data',
  'unmapped',
  'ext',
  'event',
  'metadata.log_source',
  'metadata.product.name',
  'source_type',
]);

function readCleanString(event: Record<string, unknown>, path: string): string | undefined {
  const val = resolveEventPath(event, path);
  if (typeof val !== 'string') return undefined;
  const trimmed = val.trim();
  if (!trimmed || trimmed === '-' || isEmptyJsonContainerString(trimmed)) return undefined;
  return trimmed;
}

function readCleanNumber(event: Record<string, unknown>, path: string): number | undefined {
  const val = resolveEventPath(event, path);
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  if (typeof val === 'string' && /^\d+$/.test(val.trim())) {
    const parsed = Number(val.trim());
    return Number.isFinite(parsed) ? parsed : undefined;
  }
  return undefined;
}

function firstStringAcross(
  events: readonly Record<string, unknown>[],
  paths: readonly string[],
): { value: string; field: string } | undefined {
  for (const path of paths) {
    for (const ev of events) {
      const val = readCleanString(ev, path);
      if (val) return { value: val, field: path };
    }
  }
  return undefined;
}

function collectStringsAcross(
  events: readonly Record<string, unknown>[],
  paths: readonly string[],
  maxItems = 5,
): { values: string[]; totalUnique: number; field?: string } {
  const seen = new Set<string>();
  let firstField: string | undefined;
  for (const path of paths) {
    for (const ev of events) {
      const raw = resolveEventPath(ev, path);
      const push = (item: unknown) => {
        if (typeof item !== 'string') return;
        const trimmed = item.trim();
        if (!trimmed || trimmed === '-' || isEmptyJsonContainerString(trimmed)) return;
        if (!firstField) firstField = path;
        seen.add(trimmed);
      };
      if (Array.isArray(raw)) {
        for (const item of raw) push(item);
      } else {
        push(raw);
      }
    }
  }
  const all = [...seen];
  return {
    values: all.slice(0, maxItems),
    totalUnique: all.length,
    field: firstField,
  };
}

function shortenArn(raw: string): string {
  if (!raw.startsWith('arn:')) return raw;
  const parts = raw.split('/');
  if (parts.length > 1) {
    const tail = parts[parts.length - 1]?.trim();
    if (tail) return tail;
  }
  const colonParts = raw.split(':');
  return colonParts[colonParts.length - 1]?.trim() || raw;
}

function extractRoleFromArn(raw: string): string | undefined {
  if (!raw.startsWith('arn:')) return undefined;
  const match = raw.match(/:(?:assumed-role|role)\/([^/\s]+)/);
  return match?.[1] || undefined;
}

function fileBasename(path: string): string {
  const parts = path.split(/[/\\]/).filter(Boolean);
  return parts[parts.length - 1] || path;
}

/** Humanize a snake_case or kebab-case rule name without losing known acronyms. */
export function humanizeRuleName(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return 'Detection alert';
  // Preserve already human-spaced titles (e.g. "Manual Behavioral Cloud IAM Rule").
  if (trimmed.includes(' ') && !trimmed.includes('_')) {
    return trimmed;
  }
  const words = trimmed
    .split(/[_\-\s]+/)
    .filter(Boolean)
    .map((word, index) => {
      const lower = word.toLowerCase();
      if (KNOWN_ACRONYMS[lower]) return KNOWN_ACRONYMS[lower];
      if (index === 0) return lower.charAt(0).toUpperCase() + lower.slice(1);
      return lower;
    });
  return words.join(' ') || trimmed;
}

/** Secondary mono line under the alert headline. */
export function alertSecondaryRuleLabel(
  alert: Pick<Alert, 'rule_name' | 'kind'>,
): string {
  if (alert.rule_name && alert.rule_name.trim()) return alert.rule_name.trim();
  if (alert.kind === 'risk_notable') return 'Risk alert';
  if (alert.kind === 'hunt_finding') return 'Hunt finding';
  if (alert.kind === 'metric_monitor' || alert.kind === 'slo' || alert.kind === 'synthetic') {
    return 'Monitor alert';
  }
  return 'Unknown rule';
}

function extractExplicitHeadline(alert: HeadlineAlertInput): string | undefined {
  for (const key of ['headline', 'title', 'summary'] as const) {
    const v = alert[key];
    if (typeof v === 'string') {
      const trimmed = v.trim();
      if (trimmed.length >= 4 && trimmed.length <= 180) return trimmed;
    }
  }
  const first = Array.isArray(alert.matched_events) ? alert.matched_events[0] : undefined;
  if (first && typeof first === 'object') {
    for (const key of EXPLICIT_HEADLINE_KEYS) {
      const v = (first as Record<string, unknown>)[key];
      if (typeof v === 'string') {
        const trimmed = v.trim();
        if (trimmed.length >= 4 && trimmed.length <= 180 && !trimmed.startsWith('{')) {
          return trimmed;
        }
      }
    }
  }
  return undefined;
}

function clipHeadlineSnippet(raw: string, maxLen = 88): string {
  const collapsed = raw.replace(/\s+/g, ' ').trim();
  if (collapsed.length <= maxLen) return collapsed;
  const slice = collapsed.slice(0, maxLen - 1).trimEnd();
  return `${slice}…`;
}

function extractFirstSourceLabel(
  alert: HeadlineAlertInput,
  events: readonly Record<string, unknown>[],
): string | undefined {
  const fromEvents = firstStringAcross(events, SOURCE_PATHS)?.value;
  if (fromEvents) return fromEvents;
  if (Array.isArray(alert.source_types)) {
    for (const s of alert.source_types) {
      if (typeof s === 'string' && s.trim() && !s.startsWith('_')) {
        return s.trim();
      }
    }
  }
  return undefined;
}

/**
 * Pick the most descriptive `message` across matched events for headline fallback
 * when structured OCSF fields and `rule_name` are absent. Prefers a descriptive
 * multi-token message (e.g. a command summary) over a bare IP/token when both exist.
 */
function extractMessageHeadlineSnippet(events: readonly Record<string, unknown>[]): string | undefined {
  let fallback: string | undefined;
  for (const ev of events) {
    const msg = readCleanString(ev, 'message');
    if (!msg || msg.startsWith('{') || msg.startsWith('[')) continue;
    const collapsed = msg.replace(/\s+/g, ' ').trim();
    if (!collapsed || UUID_VALUE_RE.test(collapsed)) continue;
    if (!fallback) fallback = collapsed;
    if (!isExactIpLiteral(collapsed) && collapsed.includes(' ')) {
      return clipHeadlineSnippet(collapsed);
    }
  }
  return fallback ? clipHeadlineSnippet(fallback) : undefined;
}

/**
 * Derive a concise, event-first headline stating what happened, using only real
 * data present in the alert and its matched events. Never fabricates fields and
 * never uses em-dashes.
 */
export function deriveAlertHeadline(alert: HeadlineAlertInput): string {
  const events = Array.isArray(alert.matched_events)
    ? alert.matched_events.filter((e): e is Record<string, unknown> => Boolean(e) && typeof e === 'object')
    : [];
  const first = events[0];
  const eventCount = alert.matched_event_count ?? events.length;
  const isHunt = isHuntFindingAlert(alert);

  // 1. Observability monitor alerts have their own parsed monitor title.
  if (alert.kind === 'metric_monitor' || alert.kind === 'slo' || alert.kind === 'synthetic') {
    const parsed = parseMonitorAlert({
      kind: alert.kind,
      source_id: alert.source_id,
      matched_events: events,
    });
    if (parsed?.title) return parsed.title;
  }

  // 2. Risk notables carry `entity` in matched_events[0].
  if (alert.kind === 'risk_notable') {
    const entity = first ? readCleanString(first, 'entity') : undefined;
    if (entity) return `${entity} crossed its risk limit`;
    return 'Risk threshold exceeded';
  }

  // 3. Explicit headline / summary / title field if present.
  const explicit = extractExplicitHeadline(alert);
  if (explicit) return explicit;

  const rawUser = firstStringAcross(events, USER_PATHS)?.value;
  const user = rawUser ? shortenArn(rawUser) : undefined;
  const host = firstStringAcross(events, HOST_PATHS)?.value;
  const srcIp = firstStringAcross(events, SRC_IP_PATHS)?.value;
  const entity =
    (typeof alert.entity_value === 'string' && alert.entity_value.trim()
      ? alert.entity_value.trim()
      : undefined) ||
    (first ? readCleanString(first, 'entity') : undefined);
  const subject = user || entity || host || srcIp;

  // 3b. Hunt finding with an enriched hunt title always leads with that title.
  const huntTitle = typeof alert.hunt_title === 'string' ? alert.hunt_title.trim() : '';
  if (isHunt && huntTitle) {
    if (subject && !huntTitle.toLowerCase().includes(subject.toLowerCase())) {
      return `${huntTitle} (${subject})`;
    }
    return huntTitle;
  }

  const apiOp = firstStringAcross(events, ['api.operation', 'api_operation', 'eventName'])?.value;
  const processName = firstStringAcross(events, PROCESS_PATHS)?.value;
  const queryHost = firstStringAcross(events, ['query.hostname'])?.value;
  const httpHost = firstStringAcross(events, ['http_request.url.hostname'])?.value;
  const filePath = firstStringAcross(events, FILE_PATHS)?.value;
  const classUid = first ? readCleanNumber(first, 'class_uid') : undefined;
  const statusId = first ? readCleanNumber(first, 'status_id') : undefined;

  const countSuffix = eventCount > 1 ? ` (${eventCount.toLocaleString()} events)` : '';

  // 4. API activity (CloudTrail / SaaS / IAM).
  if (apiOp) {
    if (subject) {
      return `${subject} ran ${apiOp}${countSuffix}`;
    }
    return `${apiOp}${countSuffix}`;
  }

  // 5. Authentication failure (OCSF class 3002, status_id 2).
  if (classUid === 3002 && statusId === 2) {
    const prefix = eventCount > 1
      ? `${eventCount.toLocaleString()} failed logins`
      : 'Failed login';
    if (user && host) return `${prefix} for ${user} on ${host}`;
    if (user) return `${prefix} for ${user}`;
    if (host) return `${prefix} on ${host}`;
    if (srcIp) return `${prefix} from ${srcIp}`;
  }

  // 6. Process execution.
  if (processName) {
    if (user && host) return `${user} ran ${processName} on ${host}`;
    if (user) return `${user} ran ${processName}`;
    if (host) return `${processName} ran on ${host}`;
    return `${processName}${countSuffix}`;
  }

  // 7. DNS query.
  if (queryHost) {
    if (subject) return `${subject} queried ${queryHost}`;
    return `DNS query to ${queryHost}`;
  }

  // 8. HTTP request.
  if (httpHost) {
    if (subject) return `${subject} contacted ${httpHost}`;
    return `HTTP request to ${httpHost}`;
  }

  // 9. File activity.
  if (filePath) {
    const shortFile = fileBasename(filePath);
    if (subject) return `${subject} accessed ${shortFile}`;
    const humanized = alert.rule_name ? humanizeRuleName(alert.rule_name) : 'File activity';
    return `${humanized} on ${shortFile}`;
  }

  // 10. Hunt finding, rule name, message, and source fallbacks.
  const humanizedRule = alert.rule_name ? humanizeRuleName(alert.rule_name) : undefined;
  const sourceLabel = extractFirstSourceLabel(alert, events);
  const messageSnippet = extractMessageHeadlineSnippet(events);

  if (isHunt) {
    if (humanizedRule && humanizedRule.toLowerCase() !== 'hunt finding') {
      return subject ? `${subject} triggered ${humanizedRule}` : humanizedRule;
    }
    if (subject) return `Hunt finding for ${subject}`;
    if (messageSnippet) {
      return isExactIpLiteral(messageSnippet)
        ? `Hunt finding on ${messageSnippet}`
        : `Hunt finding: ${messageSnippet}`;
    }
    if (sourceLabel) return `Hunt finding in ${sourceLabel}`;
    return 'Hunt finding';
  }

  if (subject && humanizedRule) {
    return `${subject} triggered ${humanizedRule}`;
  }
  if (humanizedRule) return humanizedRule;
  if (subject) return `Detection alert for ${subject}`;
  if (messageSnippet) return messageSnippet;
  if (sourceLabel) return `Alert in ${sourceLabel}`;
  return 'Detection alert';
}

/**
 * Extract the 4 to 6 highest-signal OCSF facts from matched events for Alert Detail
 * and expanded Match rows, instead of dumping every raw column.
 */
export function extractAlertFacts(
  events: readonly Record<string, unknown>[],
  maxFacts = 6,
): AlertFact[] {
  const validEvents = (events || []).filter(
    (e): e is Record<string, unknown> => Boolean(e) && typeof e === 'object',
  );
  if (validEvents.length === 0) return [];

  const facts: AlertFact[] = [];
  const usedValues = new Set<string>();
  const usedFields = new Set<string>();

  const pushFact = (
    label: string,
    value: string,
    opts?: { multiline?: boolean; field?: string; entityType?: AlertFactEntityType },
  ) => {
    if (facts.length >= maxFacts) return;
    const trimmed = value.trim();
    if (!trimmed) return;
    facts.push({
      label,
      value: trimmed,
      multiline: opts?.multiline,
      field: opts?.field,
      entityType: opts?.entityType,
    });
    usedValues.add(trimmed.toLowerCase());
    if (opts?.field) usedFields.add(opts.field);
  };

  // Account / User
  const userHit = firstStringAcross(validEvents, USER_PATHS);
  const rawArn = userHit?.value.startsWith('arn:') ? userHit.value : undefined;
  if (userHit) {
    pushFact('Account', shortenArn(userHit.value), { field: userHit.field, entityType: 'user' });
  }

  // Role (explicit or extracted from STS assumed-role ARN)
  const roleHit = firstStringAcross(validEvents, ROLE_PATHS);
  const derivedRole = roleHit?.value || (rawArn ? extractRoleFromArn(rawArn) : undefined);
  if (derivedRole && derivedRole.toLowerCase() !== userHit?.value.toLowerCase()) {
    pushFact('Role', derivedRole, { field: roleHit?.field, entityType: 'role' });
  }

  // Host (if distinct from account)
  const hostHit = firstStringAcross(validEvents, HOST_PATHS);
  if (hostHit && !usedValues.has(hostHit.value.toLowerCase())) {
    pushFact('Host', hostHit.value, { field: hostHit.field, entityType: 'host' });
  }

  // Source IP
  const srcIpHit = firstStringAcross(validEvents, SRC_IP_PATHS);
  if (srcIpHit && !usedValues.has(srcIpHit.value.toLowerCase())) {
    pushFact('From', srcIpHit.value, { field: srcIpHit.field, entityType: 'ip' });
  }

  // Destination (hostname or IP + optional port; bracket IPv6 literals per RFC 3986)
  const dstHostHit = firstStringAcross(validEvents, DST_HOST_PATHS);
  const dstIpHit = firstStringAcross(validEvents, DST_IP_PATHS);
  const dstBase = dstHostHit?.value || dstIpHit?.value;
  if (dstBase && !usedValues.has(dstBase.toLowerCase())) {
    const port = readCleanNumber(validEvents[0], 'dst_endpoint.port')
      ?? readCleanNumber(validEvents[0], 'dest_port');
    const formattedDst =
      port != null && port > 0
        ? isExactIpv6Literal(dstBase)
          ? `[${dstBase}]:${port}`
          : `${dstBase}:${port}`
        : dstBase;
    pushFact('Target', formattedDst, {
      field: dstHostHit?.field || dstIpHit?.field,
      entityType: dstHostHit ? 'host' : 'ip',
    });
  }

  // Action / Operation
  const actionHit = firstStringAcross(validEvents, ACTION_PATHS);
  if (actionHit) {
    pushFact('Action', actionHit.value, { field: actionHit.field });
  }

  // Process & Command
  const procHit = firstStringAcross(validEvents, PROCESS_PATHS);
  if (procHit && !usedValues.has(procHit.value.toLowerCase())) {
    pushFact('Process', procHit.value, { field: procHit.field, entityType: 'process' });
  }
  const cmdHit = firstStringAcross(validEvents, CMD_PATHS);
  if (cmdHit && !usedValues.has(cmdHit.value.toLowerCase())) {
    pushFact('Command', cmdHit.value, { field: cmdHit.field });
  }

  // Secrets / Resources / File / URL
  const secrets = collectStringsAcross(validEvents, SECRET_PATHS, 5);
  if (secrets.values.length > 0) {
    const lines = [...secrets.values];
    if (secrets.totalUnique > secrets.values.length) {
      lines.push(`+${secrets.totalUnique - secrets.values.length} more`);
    }
    pushFact(secrets.totalUnique > 1 ? 'Secrets' : 'Secret', lines.join('\n'), {
      multiline: lines.length > 1,
      field: secrets.field,
    });
  } else {
    const resources = collectStringsAcross(validEvents, RESOURCE_PATHS, 5);
    if (resources.values.length > 0) {
      const lines = [...resources.values];
      if (resources.totalUnique > resources.values.length) {
        lines.push(`+${resources.totalUnique - resources.values.length} more`);
      }
      pushFact(resources.totalUnique > 1 ? 'Resources' : 'Resource', lines.join('\n'), {
        multiline: lines.length > 1,
        field: resources.field,
      });
    }
  }

  const fileHit = firstStringAcross(validEvents, FILE_PATHS);
  if (fileHit && !usedValues.has(fileHit.value.toLowerCase())) {
    pushFact('File', fileHit.value, { field: fileHit.field, entityType: 'file' });
  }

  const urlHit = firstStringAcross(validEvents, URL_PATHS);
  if (urlHit && !usedValues.has(urlHit.value.toLowerCase())) {
    const isDomainField =
      urlHit.field === 'query.hostname' || urlHit.field === 'http_request.url.hostname';
    const label = isDomainField ? 'Domain' : 'URL';
    pushFact(label, urlHit.value, {
      field: urlHit.field,
      entityType: isDomainField ? 'domain' : 'url',
    });
  }

  // Error / Status
  const errHit = firstStringAcross(validEvents, ERROR_PATHS);
  if (errHit) {
    pushFact('Error', errHit.value, { field: errHit.field });
  } else if (facts.length < maxFacts) {
    const statusId = readCleanNumber(validEvents[0], 'status_id');
    const dispId = readCleanNumber(validEvents[0], 'disposition_id');
    if (statusId === 2) pushFact('Outcome', 'Failure', { field: 'status_id' });
    else if (dispId === 2) pushFact('Outcome', 'Blocked', { field: 'disposition_id' });
  }

  // Fill remaining slots up to 4 (or maxFacts for aggregate rows) from clean scalar/array columns
  // on the first event so stats/risk alerts never show an empty facts grid.
  const targetMin = isAggregateRow(validEvents[0]) ? maxFacts : Math.min(4, maxFacts);
  if (facts.length < targetMin) {
    for (const [key, raw] of Object.entries(validEvents[0])) {
      if (facts.length >= targetMin) break;
      if (
        usedFields.has(key) ||
        SKIP_AGGREGATE_FACT_KEYS.has(key) ||
        isHiddenInternalKey(key)
      ) {
        continue;
      }
      let formatted: string | undefined;
      if (typeof raw === 'string') {
        const trimmed = raw.trim();
        if (
          trimmed &&
          trimmed !== '-' &&
          !isEmptyJsonContainerString(trimmed) &&
          !(UUID_VALUE_RE.test(trimmed) && /(?:^|[._])(?:id|uid|uuid)$/i.test(key))
        ) {
          formatted = trimmed;
        }
      } else if (typeof raw === 'number' && Number.isFinite(raw)) {
        formatted = raw.toLocaleString();
      } else if (typeof raw === 'boolean') {
        formatted = raw ? 'true' : 'false';
      } else if (Array.isArray(raw)) {
        const scalars = raw
          .filter((x) => typeof x === 'string' || typeof x === 'number')
          .map((x) => String(x).trim())
          .filter(Boolean);
        if (scalars.length > 0) {
          formatted = scalars.length > 3
            ? `${scalars.slice(0, 3).join(', ')} (+${scalars.length - 3} more)`
            : scalars.join(', ');
        }
      }
      if (!formatted || usedValues.has(formatted.toLowerCase())) continue;
      const label = key
        .split(/[._]+/)
        .filter(Boolean)
        .map((w, idx) => (idx === 0 ? w.charAt(0).toUpperCase() + w.slice(1) : w))
        .join(' ');
      pushFact(label, formatted, { field: key });
    }
  }

  // Log source fallback when slots remain (surfaces `source_type` / `metadata.log_source`
  // on sparse evidence rows without ever falling back to bare event UUIDs).
  if (facts.length < maxFacts) {
    const sources = collectStringsAcross(validEvents, SOURCE_PATHS, 4);
    if (sources.values.length > 0) {
      const value =
        sources.totalUnique > sources.values.length
          ? `${sources.values.join(', ')} (+${sources.totalUnique - sources.values.length} more)`
          : sources.values.join(', ');
      if (!usedValues.has(value.toLowerCase())) {
        pushFact('Source', value, { field: sources.field });
      }
    }
  }

  return facts.slice(0, maxFacts);
}

/** Canonical primary entity string for repeat folding, search matching, and baseline lookup. */
export function extractPrimaryEntity(
  alert: Pick<Alert, 'matched_events'>,
  resolveEntityType?: (fieldName: string) => string | undefined,
): string {
  const events = Array.isArray(alert.matched_events) ? alert.matched_events : [];
  if (events.length === 0) return '';
  const ent = extractEntity(events, resolveEntityType);
  if (ent.id !== 'unknown' && ent.label && ent.label !== 'unknown') {
    return ent.label;
  }
  const fallback = firstStringAcross(events, [...USER_PATHS, ...HOST_PATHS, ...SRC_IP_PATHS]);
  return fallback ? shortenArn(fallback.value) : '';
}

/** Consistent owner formatting across Alerts list and Alert Detail. */
export function formatAlertOwner(
  alert: Pick<Alert, 'assigned_to' | 'assignee_name'>,
  currentUser?: CurrentUserRef | null,
): AlertOwnerDisplay {
  const resolved = alertAssigneeLabel(alert);
  if (!resolved) {
    return {
      detailLabel: 'Unassigned',
      listLabel: 'Unassigned',
      isAssigned: false,
      isCurrentUser: false,
    };
  }
  const lowerResolved = resolved.trim().toLowerCase();
  const isCurrentUser = Boolean(
    currentUser &&
      ((currentUser.id && alert.assigned_to && currentUser.id === alert.assigned_to) ||
        (currentUser.name && currentUser.name.trim().toLowerCase() === lowerResolved) ||
        (currentUser.email && currentUser.email.trim().toLowerCase() === lowerResolved)),
  );
  return {
    detailLabel: resolved,
    listLabel: isCurrentUser ? 'You' : resolved,
    isAssigned: true,
    isCurrentUser,
  };
}

/** Human-readable schedule phrase for a detection rule header. */
export function formatRuleSchedule(
  rule: Pick<DetectionRule, 'detection_mode' | 'realtime_enabled' | 'schedule_cron'>,
): string {
  if (rule.detection_mode === 'real-time' || rule.realtime_enabled) {
    return 'Real-time';
  }
  const cron = rule.schedule_cron?.trim();
  if (!cron) return 'Scheduled';
  if (cron === '* * * * *') return 'Runs every minute';
  const everyMin = cron.match(/^\*\/(\d+)\s+\*\s+\*\s+\*\s+\*$/);
  if (everyMin) {
    const n = Number(everyMin[1]);
    return n === 1 ? 'Runs every minute' : `Runs every ${n} minutes`;
  }
  const everyHour = cron.match(/^0\s+\*\/(\d+)\s+\*\s+\*\s+\*$/);
  if (everyHour) {
    const n = Number(everyHour[1]);
    return n === 1 ? 'Runs every hour' : `Runs every ${n} hours`;
  }
  if (/^\d+\s+\*\s+\*\s+\*\s+\*$/.test(cron)) return 'Runs every hour';
  if (/^\d+\s+\d+\s+\*\s+\*\s+\*$/.test(cron)) return 'Runs daily';
  return `Schedule ${cron}`;
}

/** Concise one-line summary for a collapsed sample event row on Alert Detail. */
export function extractEventSummary(
  event: Record<string, unknown>,
  fallbackDate: Date,
): { time: string; action: string; context: string } {
  const ts = extractEventTime(event) ?? fallbackDate;
  const h = String(ts.getUTCHours()).padStart(2, '0');
  const m = String(ts.getUTCMinutes()).padStart(2, '0');
  const s = String(ts.getUTCSeconds()).padStart(2, '0');
  const time = `${h}:${m}:${s}`;

  const action =
    firstStringAcross([event], ACTION_PATHS)?.value ||
    firstStringAcross([event], PROCESS_PATHS)?.value ||
    firstStringAcross([event], ['query.hostname', 'http_request.url.path', 'class_name'])?.value ||
    extractMessageHeadlineSnippet([event]) ||
    firstStringAcross([event], SOURCE_PATHS)?.value ||
    'Matched event';

  const rawUser = firstStringAcross([event], USER_PATHS)?.value;
  const user = rawUser ? shortenArn(rawUser) : undefined;
  const host = firstStringAcross([event], HOST_PATHS)?.value;
  const srcIp = firstStringAcross([event], SRC_IP_PATHS)?.value;

  let context = '';
  if (user && srcIp) context = `${user} from ${srcIp}`;
  else if (user && host) context = `${user} on ${host}`;
  else if (host && srcIp) context = `${host} (${srcIp})`;
  else context = user || host || srcIp || '';

  return { time, action, context };
}

/** Flatten non-internal event fields into deduplicated sorted key/value pairs for expanded sample inspection. */
export function flattenEventFields(
  event: Record<string, unknown>,
): Array<[string, string]> {
  if (!event || typeof event !== 'object' || Array.isArray(event)) return [];
  const entries = new Map<string, string>();
  const recordEntry = (key: string, val: string) => {
    if (!entries.has(key)) entries.set(key, val);
  };
  const walk = (obj: Record<string, unknown>, prefix: string, depth: number) => {
    for (const [k, v] of Object.entries(obj)) {
      const fullKey = prefix ? `${prefix}.${k}` : k;
      if (isHiddenInternalKey(k) || isHiddenInternalKey(fullKey)) continue;
      if (v === null || v === undefined) continue;
      if (isPlainObject(v)) {
        if (depth < 6 && Object.keys(v).length > 0) {
          walk(v, fullKey, depth + 1);
        }
        continue;
      }
      if (Array.isArray(v)) {
        if (v.length === 0) continue;
        const formatted = v
          .map((item) => {
            if (typeof item === 'object' && item !== null) {
              try {
                return JSON.stringify(item);
              } catch {
                return String(item);
              }
            }
            return String(item);
          })
          .join(', ');
        if (formatted.trim()) recordEntry(fullKey, formatted);
        continue;
      }
      const str = String(v).trim();
      if (!str || isEmptyJsonContainerString(str)) continue;
      recordEntry(fullKey, str);
    }
  };
  walk(event, '', 0);
  return [...entries.entries()].sort((a, b) => a[0].localeCompare(b[0]));
}

function alertCreatedMs(iso: string): number {
  const t = new Date(iso).getTime();
  return Number.isFinite(t) ? t : 0;
}

/**
 * Group alerts into New, Acknowledged, Closed (omitting empty groups), sort New
 * most-severe-first then newest, and fold repeated alerts sharing the same
 * `(rule_id || rule_name, primaryEntity)` inside each status group.
 */
export function groupAndFoldAlerts<T extends Alert>(
  alerts: readonly T[],
  options?: {
    caseNumbersById?: ReadonlyMap<string, number>;
    resolveEntityType?: (fieldName: string) => string | undefined;
  },
): AlertStatusGroup<T>[] {
  const buckets: Record<'new' | 'acknowledged' | 'closed', T[]> = {
    new: [],
    acknowledged: [],
    closed: [],
  };

  for (const alert of alerts) {
    if (alert.status === 'acknowledged') buckets.acknowledged.push(alert);
    else if (alert.status === 'closed') buckets.closed.push(alert);
    else buckets.new.push(alert);
  }

  // New: most severe first, then newest.
  buckets.new.sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[a.severity] ?? 99) - (SEVERITY_RANK[b.severity] ?? 99);
    if (sevDiff !== 0) return sevDiff;
    return alertCreatedMs(b.created_at) - alertCreatedMs(a.created_at);
  });

  // Acknowledged & Closed: newest first, tie-break by severity.
  const newestFirst = (a: T, b: T) => {
    const timeDiff = alertCreatedMs(b.created_at) - alertCreatedMs(a.created_at);
    if (timeDiff !== 0) return timeDiff;
    return (SEVERITY_RANK[a.severity] ?? 99) - (SEVERITY_RANK[b.severity] ?? 99);
  };
  buckets.acknowledged.sort(newestFirst);
  buckets.closed.sort(newestFirst);

  const foldBucket = (list: T[], sortBySeverity: boolean): FoldedAlertRow<T>[] => {
    const rows: FoldedAlertRow<T>[] = [];
    const byFoldKey = new Map<string, FoldedAlertRow<T>>();

    for (const alert of list) {
      const ruleKey = alert.rule_id || alert.rule_name || alert.kind || 'alert';
      const primaryEntity = extractPrimaryEntity(alert, options?.resolveEntityType);
      const headline = deriveAlertHeadline(alert);
      const secondaryLabel = alertSecondaryRuleLabel(alert);
      const caseId = alert.case_id;
      const caseNumber = alert.case_number ?? (caseId ? options?.caseNumbersById?.get(caseId) : undefined);

      // Fold alerts sharing the same rule + primary entity (when entity is resolved).
      const foldKey = primaryEntity ? `${ruleKey}::${primaryEntity.toLowerCase()}` : null;
      const existing = foldKey ? byFoldKey.get(foldKey) : undefined;
      if (existing) {
        existing.alerts.push(alert);
        existing.alertIds.push(alert.id);
        existing.count = existing.alerts.length;
        if (!existing.caseId && caseId) {
          existing.caseId = caseId;
          existing.caseNumber = caseNumber;
        }
        // Keep the newest alert as lead unless sortBySeverity prefers a higher severity.
        const existingSev = SEVERITY_RANK[existing.lead.severity] ?? 99;
        const nextSev = SEVERITY_RANK[alert.severity] ?? 99;
        const isNewer = alertCreatedMs(alert.created_at) > alertCreatedMs(existing.lead.created_at);
        if ((sortBySeverity && nextSev < existingSev) || (!sortBySeverity && isNewer) || (sortBySeverity && nextSev === existingSev && isNewer)) {
          existing.lead = alert;
          existing.headline = headline;
          existing.eventCount = alert.matched_event_count ?? alert.matched_events?.length ?? 0;
        }
      } else {
        const row: FoldedAlertRow<T> = {
          key: alert.id,
          lead: alert,
          alerts: [alert],
          alertIds: [alert.id],
          count: 1,
          headline,
          secondaryLabel,
          primaryEntity,
          eventCount: alert.matched_event_count ?? alert.matched_events?.length ?? 0,
          caseId,
          caseNumber,
        };
        rows.push(row);
        if (foldKey) byFoldKey.set(foldKey, row);
      }
    }

    return rows;
  };

  const groups: AlertStatusGroup<T>[] = [];
  const defs: Array<{ id: 'new' | 'acknowledged' | 'closed'; label: string; sortBySev: boolean }> = [
    { id: 'new', label: 'New', sortBySev: true },
    { id: 'acknowledged', label: 'Acknowledged', sortBySev: false },
    { id: 'closed', label: 'Closed', sortBySev: false },
  ];

  for (const def of defs) {
    const items = buckets[def.id];
    if (items.length === 0) continue;
    groups.push({
      id: def.id,
      label: def.label,
      rows: foldBucket(items, def.sortBySev),
      alertCount: items.length,
    });
  }

  return groups;
}

/** Semantic severity label (sentence-case, never all-caps). */
export function severityLabel(severity: string): string {
  switch (severity.toLowerCase()) {
    case 'critical':
      return 'Critical';
    case 'high':
      return 'High';
    case 'medium':
      return 'Medium';
    case 'low':
      return 'Low';
    case 'informational':
    case 'info':
      return 'Informational';
    default:
      return severity;
  }
}

/** Semantic Tailwind token class for severity text (theme-parity safe across all 11 themes). */
export function severityTextClass(severity: string): string {
  switch (severity.toLowerCase()) {
    case 'critical':
      return 'text-destructive font-medium';
    case 'high':
      return 'text-warning font-medium';
    default:
      return 'text-muted-foreground';
  }
}
