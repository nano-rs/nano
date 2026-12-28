// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-482 — shared constants + derivation helpers for the rules redesign.
// Lifted from design-ref/shadcn/rules-data.jsx + rules-overview.jsx, normalized
// against the real DetectionRule shape.

import type { DailyStat, DetectionRule } from '@/lib/api/types';
import { searchQueryForUrl } from '@/lib/search-query-url';

export type BandId = 'firing' | 'active' | 'silent' | 'staging' | 'disabled';
export type SeverityKey = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type RuleView = ReturnType<typeof buildRuleView>;

export interface SevMeta {
  color: string;
  label: string;
}

export const SEV_META: Record<SeverityKey, SevMeta> = {
  critical: { color: 'oklch(62% 0.22 18)', label: 'Critical' },
  high: { color: 'oklch(72% 0.18 28)', label: 'High' },
  medium: { color: 'oklch(80% 0.15 78)', label: 'Medium' },
  low: { color: 'oklch(68% 0.11 215)', label: 'Low' },
  info: { color: 'oklch(55% 0.04 250)', label: 'Info' },
};

export interface BandMeta {
  id: BandId;
  label: string;
  hint: string;
  accent: string;
  defaultOpen: boolean;
}

export const BANDS: BandMeta[] = [
  { id: 'firing', label: 'Firing now', hint: 'Matched in the last hour', accent: 'oklch(72% 0.18 28)', defaultOpen: true },
  { id: 'active', label: 'Active', hint: 'Matched in the last 30 days', accent: 'oklch(70% 0.14 160)', defaultOpen: true },
  { id: 'silent', label: 'Silent', hint: 'No matches in over 30 days, or never: the threat is absent, or the rule or its data is broken', accent: 'oklch(80% 0.15 78)', defaultOpen: true },
  { id: 'staging', label: 'Staging', hint: 'Being written; does not run yet', accent: 'var(--primary)', defaultOpen: false },
  { id: 'disabled', label: 'Disabled', hint: 'Paused; does not run', accent: 'var(--muted-foreground)', defaultOpen: false },
];

export interface LandingGroupMeta {
  id: BandId;
  label: string;
  hint: string;
}

/** NAN-6163 — Group order and labels for the redesigned /rules landing page. */
export const LANDING_GROUPS: LandingGroupMeta[] = [
  { id: 'firing', label: 'Firing now', hint: 'Matched in the last hour' },
  { id: 'active', label: 'This month', hint: 'Matched in the last 30 days' },
  { id: 'silent', label: 'Silent', hint: 'No matches in 30 days' },
  { id: 'staging', label: 'Staging', hint: 'Not running yet' },
  { id: 'disabled', label: 'Paused', hint: 'Disabled' },
];

// MITRE tactic chip labels — match what rule metadata stores.
export const TACTIC_CHIPS = [
  'All tactics',
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Collection',
  'Command and Control',
  'Exfiltration',
  'Impact',
];

function parseUTC(ts?: string): Date | undefined {
  if (!ts) return undefined;
  let s = ts.trim();
  if (!s.includes('Z') && !s.includes('+') && !s.includes('-', 10)) {
    s = s.includes('T') ? `${s}Z` : `${s.replace(' ', 'T')}Z`;
  }
  return new Date(s);
}

function normalizeSeverity(raw: DetectionRule['severity']): SeverityKey {
  if (raw === 'informational') return 'info';
  return raw as SeverityKey;
}

function utcDayString(d: Date): string {
  return d.toISOString().slice(0, 10);
}

function utcDayDiff(fromYmd: string, toYmd: string): number {
  const from = Date.parse(`${fromYmd}T00:00:00Z`);
  const to = Date.parse(`${toYmd}T00:00:00Z`);
  if (Number.isNaN(from) || Number.isNaN(to)) return Number.POSITIVE_INFINITY;
  return Math.floor((to - from) / 86_400_000);
}

function latestStatMatchDate(stats: DailyStat[] | undefined): string | undefined {
  if (!stats || stats.length === 0) return undefined;
  let latest: string | undefined;
  for (const s of stats) {
    if (s.match_count > 0 && (!latest || s.date > latest)) {
      latest = s.date;
    }
  }
  return latest;
}

/** A running rule with no match for longer than this is silent (glossary `silent-rule`). */
export const SILENT_AFTER_DAYS = 30;

// Classify into visual band. Uses last_match_at against real time — firing = <1h,
// active = matched within SILENT_AFTER_DAYS, silent = never or longer ago.
// When `activity` is passed, reconciles todayCount / dailyStats so a rule with
// recent matches is never classified as silent when `last_match_at` lags behind.
// Paused/staging rules get their own bands regardless of last match.
export function bandOf(
  rule: DetectionRule,
  now: Date = new Date(),
  activity?: { todayCount?: number; dailyStats?: DailyStat[] },
): BandId {
  if (rule.mode === 'staging') return 'staging';
  if (rule.mode === 'paused') return 'disabled';
  const last = parseUTC(rule.last_match_at);
  if (last && !Number.isNaN(last.getTime())) {
    const ageH = (now.getTime() - last.getTime()) / 36e5;
    if (ageH < 1) return 'firing';
    if (ageH <= 24 * SILENT_AFTER_DAYS) return 'active';
  }
  if ((activity?.todayCount ?? 0) > 0) return 'active';
  const latestStat = latestStatMatchDate(activity?.dailyStats);
  if (latestStat && utcDayDiff(latestStat, utcDayString(now)) <= SILENT_AFTER_DAYS) {
    return 'active';
  }
  return 'silent';
}

/** 28-day UTC daily match series ending on today UTC, reconciled with todayCount. */
export function buildActivitySeries(
  stats: DailyStat[] | undefined,
  todayCount: number,
  days = 28,
  now: Date = new Date(),
): number[] {
  const byDate = new Map(stats?.map((s) => [s.date, s.match_count]) || []);
  const todayStr = utcDayString(now);
  const baseUtc = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const out: number[] = [];
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(baseUtc);
    d.setUTCDate(d.getUTCDate() - i);
    const iso = utcDayString(d);
    const statCount = byDate.get(iso) ?? 0;
    out.push(iso === todayStr ? Math.max(todayCount, statCount) : statCount);
  }
  return out;
}

function formatRelativeLastMatch(d: Date, now: Date): string {
  const mins = Math.floor((now.getTime() - d.getTime()) / 60000);
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `${days}d ago`;
  return utcDayString(d);
}

/**
 * Reconciles `last_match_at` with `todayCount` and 28-day `dailyStats` so a rule
 * that matched today (or in the last 28 days) never reads "Never".
 */
export function reconcileLastMatchLabel(
  rule: DetectionRule,
  todayCount: number,
  dailyStats: DailyStat[] | undefined,
  now: Date = new Date(),
): { label: string; hasMatched: boolean } {
  const todayStr = utcDayString(now);
  const parsedLast = parseUTC(rule.last_match_at);
  const validLast = parsedLast && !Number.isNaN(parsedLast.getTime()) ? parsedLast : undefined;

  if (validLast) {
    const lastDay = utcDayString(validLast);
    const ageMs = now.getTime() - validLast.getTime();
    if (todayCount > 0 && lastDay < todayStr && ageMs >= 24 * 3600_000) {
      return { label: 'Today', hasMatched: true };
    }
    return { label: formatRelativeLastMatch(validLast, now), hasMatched: true };
  }

  if (todayCount > 0) {
    return { label: 'Today', hasMatched: true };
  }

  const latestStat = latestStatMatchDate(dailyStats);
  if (latestStat) {
    const diffDays = utcDayDiff(latestStat, todayStr);
    if (diffDays <= 0) return { label: 'Today', hasMatched: true };
    if (diffDays < 30) return { label: `${diffDays}d ago`, hasMatched: true };
    return { label: latestStat, hasMatched: true };
  }

  return { label: 'Never', hasMatched: false };
}

export function formatLastMatch(d: Date | undefined, now: Date = new Date()): string {
  if (!d) return 'Never';
  const mins = Math.floor((now.getTime() - d.getTime()) / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `${days}d ago`;
  return d.toISOString().slice(0, 10);
}

// ATT&CK Enterprise tactic ids → the display names the tactic chips use.
// ATT&CK v19 renamed TA0005 to "Stealth" and split out TA0112; the chip keeps
// the long-standing "Defense Evasion" label and both names resolve to it.
export const TACTIC_ID_TO_NAME: Record<string, string> = {
  TA0043: 'Reconnaissance',
  TA0042: 'Resource Development',
  TA0001: 'Initial Access',
  TA0002: 'Execution',
  TA0003: 'Persistence',
  TA0004: 'Privilege Escalation',
  TA0005: 'Defense Evasion',
  TA0112: 'Defense Impairment',
  TA0006: 'Credential Access',
  TA0007: 'Discovery',
  TA0008: 'Lateral Movement',
  TA0009: 'Collection',
  TA0011: 'Command and Control',
  TA0010: 'Exfiltration',
  TA0040: 'Impact',
};

const TACTIC_NAME_TO_ID: Record<string, string> = (() => {
  const m: Record<string, string> = {};
  for (const [id, name] of Object.entries(TACTIC_ID_TO_NAME)) m[name.toLowerCase()] = id;
  m['stealth'] = 'TA0005';
  return m;
})();

/** `TA0001`, `initial-access`, `initial_access` or `Initial Access` → `Initial Access`. */
export function tacticLabel(raw: string): string {
  const t = raw.trim();
  if (!t) return t;
  const id = t.toUpperCase();
  if (/^TA\d{4}$/.test(id)) return TACTIC_ID_TO_NAME[id] ?? id;
  const words = t.split(/[-_\s]+/).filter(Boolean);
  const key = words.join(' ').toLowerCase();
  const known = TACTIC_NAME_TO_ID[key];
  if (known) return TACTIC_ID_TO_NAME[known];
  return words
    .map((w, i) => (i > 0 && w.toLowerCase() === 'and' ? 'and' : w[0].toUpperCase() + w.slice(1)))
    .join(' ');
}

/** The ATT&CK id for a tactic in any of the forms `tacticLabel` accepts. */
export function tacticId(raw: string): string | undefined {
  const t = raw.trim().toUpperCase();
  if (/^TA\d{4}$/.test(t)) return t;
  return TACTIC_NAME_TO_ID[tacticLabel(raw).toLowerCase()];
}

/** Every tactic on the rule as a display label (deduplicated, in order). */
export function ruleTactics(rule: Pick<DetectionRule, 'mitre_tactics'>): string[] {
  const out: string[] = [];
  for (const raw of rule.mitre_tactics ?? []) {
    const label = tacticLabel(raw);
    if (label && !out.includes(label)) out.push(label);
  }
  return out;
}

/** Whether a rule carries `chip` among ANY of its tactics (id or name tagged). */
export function ruleHasTactic(rule: Pick<DetectionRule, 'mitre_tactics'>, chip: string): boolean {
  if (chip === 'All tactics') return true;
  const want = tacticLabel(chip).toLowerCase();
  return ruleTactics(rule).some((t) => t.toLowerCase() === want);
}

// The primary MITRE tactic as a display label. Rule data stores tactics as ids
// (`TA0001`), slugs (`initial-access`) or labels; all render as the label.
export function primaryTactic(rule: DetectionRule): string | undefined {
  return ruleTactics(rule)[0];
}

export function primaryTechnique(rule: DetectionRule): string | undefined {
  return rule.mitre_techniques?.[0];
}

// Build the frontend view model the list components consume. Keeps the raw
// DetectionRule on the side so actions that hit the API still work.
export function buildRuleView(rule: DetectionRule, todayCount: number, activity: number[]) {
  return {
    raw: rule,
    id: rule.id,
    name: rule.name,
    severity: normalizeSeverity(rule.severity),
    mode: (rule.detection_mode || 'scheduled') as 'scheduled' | 'real-time',
    detectionStatus: rule.mode,
    lastMatch: parseUTC(rule.last_match_at),
    today: todayCount,
    activity,
    tactic: primaryTactic(rule),
    tech: primaryTechnique(rule),
    author: rule.author || '—',
    owner: rule.author?.trim() || undefined,
    query: rule.query,
    matchCount: rule.match_count || 0,
    // NAN-1791: retro-hunt rules have no nPL query — they edit/inspect on their
    // own surface (/rules/retro-hunt/:id) and are badged in the list.
    kind: rule.kind || 'standard',
  };
}

// Syntax-highlighter used in the expanded row. Mirrors the mockup's pattern;
// real CodeMirror-driven highlighting is available via CodeViewer for the full
// editor surface, but the sparse inline preview reads better with a compact
// tokenizer.
type HLPart = { type: 'text' | 'str' | 'kw' | 'cmd' | 'num' | 'op'; v: string };

// Keywords and the OCSF routing / enum fields highlighted in the preview.
// Dotted OCSF paths (`metadata.log_source`) are one token.
const KEYWORDS = new Set([
  'where', 'by', 'as', 'and', 'or', 'not', 'in', 'stats', 'dc', 'count', 'values', 'range',
  'iplocation', 'mvcount', 'sort', 'head', 'table', 'timechart', 'eval', 'top', 'rare',
  'transaction', 'tree', 'sequence', 'funnel', 'asset', 'cloud', 'lateral',
  'metadata.log_source', 'class_uid', 'category_uid', 'activity_id', 'type_uid',
  'status_id', 'severity_id', 'disposition_id', 'action_id', 'logon_type_id',
]);

const HL_TOKEN = /("[^"]*"|'[^']*'|\|\s*\w+|[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*|[=><!]+|\b\d+\b)/g;

export function highlightLogic(t: string): HLPart[] {
  const parts: HLPart[] = [];
  const regex = new RegExp(HL_TOKEN.source, 'g');
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(t)) !== null) {
    if (m.index > last) parts.push({ type: 'text', v: t.slice(last, m.index) });
    const tok = m[0];
    if (/^["']/.test(tok)) parts.push({ type: 'str', v: tok });
    else if (/^\|/.test(tok)) parts.push({ type: 'cmd', v: tok });
    else if (/^\d+$/.test(tok)) parts.push({ type: 'num', v: tok });
    else if (/^[=><!]+$/.test(tok)) parts.push({ type: 'op', v: tok });
    else if (KEYWORDS.has(tok) || KEYWORDS.has(tok.toLowerCase())) parts.push({ type: 'kw', v: tok });
    else parts.push({ type: 'text', v: tok });
    last = m.index + tok.length;
  }
  if (last < t.length) parts.push({ type: 'text', v: t.slice(last) });
  return parts;
}

/** `2026-12-05 16:45 UTC` from an RFC 3339 / ClickHouse timestamp. */
export function formatUtcMinute(ts: string | undefined): string {
  const d = parseUTC(ts);
  if (!d || Number.isNaN(d.getTime())) return '—';
  return `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

/** What a stored match is about: its event label and entity from the
 *  detection envelope (`_match_event_label`, `_match_entity`) when present. */
export function matchSummary(events: Record<string, unknown>[] | undefined): {
  label?: string;
  entity?: string;
} {
  const first = events?.[0];
  if (!first) return {};
  const str = (v: unknown) => (typeof v === 'string' && v.trim() ? v.trim() : undefined);
  return { label: str(first._match_event_label), entity: str(first._match_entity) };
}

/** Where a rule is edited: retro-hunt rules have their own surface (NAN-1791). */
export function ruleEditPath(rule: { id: string; kind?: string | null }): string {
  return rule.kind === 'retro_hunt' ? `/rules/retro-hunt/${rule.id}` : `/rules/editor/${rule.id}`;
}

/** `17:05` (UTC HH:MM) for compact recent-match timestamps. */
export function formatUtcTimeHHMM(ts: string | undefined): string {
  const d = parseUTC(ts);
  if (!d || Number.isNaN(d.getTime())) return '--:--';
  return d.toISOString().slice(11, 16);
}

/** Compact scheduling lag (`42s`, `6m`, `1h 15m`) for the /rules health stat. */
export function formatLagCompact(secs: number): string {
  const safe = Math.max(0, Math.round(secs));
  if (safe < 60) return `${safe}s`;
  if (safe < 3600) return `${Math.max(1, Math.round(safe / 60))}m`;
  const h = Math.floor(safe / 3600);
  const m = Math.round((safe % 3600) / 60);
  if (m >= 60) return `${h + 1}h`;
  return m > 0 ? `${h}h ${m}m` : `${h}h`;
}

/** Case-insensitive match over rule name, nPL logic, MITRE tactics, and owner. */
export function ruleMatchesSearch(rule: RuleView, needle: string): boolean {
  if (!needle) return true;
  const haystack = [
    rule.name,
    rule.query,
    rule.owner ?? '',
    ...ruleTactics(rule.raw),
    ...(rule.raw.mitre_tactics ?? []),
  ]
    .join(' ')
    .toLowerCase();
  return haystack.includes(needle);
}

/** Where "Test on past data" navigates for a rule given caller permissions. */
export function ruleTestPath(
  rule: { id: string; kind?: string | null; query?: string },
  perms: { canEdit: boolean; canSearch: boolean },
): string | null {
  if (rule.kind === 'retro_hunt') return `/rules/retro-hunt/${rule.id}`;
  if (perms.canEdit) return `/rules/editor/${rule.id}?test=1`;
  if (perms.canSearch && rule.query) {
    return `/search?q=${encodeURIComponent(searchQueryForUrl(rule.query))}`;
  }
  return null;
}
