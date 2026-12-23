// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-504 — view-model helpers for the redesigned Rule Repositories page.
//
// The mockup carries fields that don't exist on the real `RepositoryRule` /
// `RuleRepository` shapes (per-rule commit, author, NEW vs AVAILABLE, drift,
// test-run sparkline). These helpers fold what we do have into the shape the
// new components consume, and gracefully default the rest.

import type {
  RepositoryRule,
  RuleRepository,
  UpdatedRule,
} from '@/lib/api/rule-repositories';

export type RepoRuleStatus =
  | 'NEW'
  | 'UPDATED'
  | 'IMPORTED'
  | 'DRIFT'
  | 'DELETED'
  | 'AVAILABLE';

export type RepoSeverity = 'critical' | 'high' | 'medium' | 'low' | 'unknown';

export interface RepoRuleView {
  id: string;
  name: string;
  desc: string;
  path: string;
  status: RepoRuleStatus;
  severity: RepoSeverity;
  mitre: string[];
  source: string;
  destSource: string;
  commit: string;
  author: string;
  updated: string;
  raw: RepositoryRule;
  // present only when in `getUpstreamUpdates`
  upstream?: UpdatedRule;
}

export interface RepoView {
  id: string;
  slug: string;
  org: string;
  name: string;
  url: string;
  branch: string;
  visibility: 'public' | 'private';
  total: number;
  counts: {
    available: number;
    needsUpdate: number;
    imported: number;
    drift: number;
    deleted: number;
  };
  lastCommit: { sha: string };
  lastSync: { ts: string | null; relative: string; result: 'ok' | 'warn' | 'failed' | 'pending' };
  nextSync: { in: string; cadence: string };
  autoSync: 'off' | 'hourly' | '4h' | 'daily';
  raw: RuleRepository;
}

const SEV_SET: ReadonlySet<RepoSeverity> = new Set(['critical', 'high', 'medium', 'low']);

export function normalizeSeverity(s: string | null | undefined): RepoSeverity {
  const lc = (s || '').toLowerCase();
  return SEV_SET.has(lc as RepoSeverity) ? (lc as RepoSeverity) : 'unknown';
}

export function deriveSlug(repo: RuleRepository): { slug: string; org: string; name: string } {
  // Pull org/name from URL if it looks like a github/gitlab URL, else fall back
  // to the slug/name on the record.
  const m = repo.url.match(/[:/]([^/:]+)\/([^/]+?)(?:\.git)?$/);
  if (m) return { slug: `${m[1]}/${m[2]}`, org: m[1], name: m[2] };
  const slug = repo.slug || repo.name;
  const parts = slug.split('/');
  return parts.length >= 2
    ? { slug, org: parts[0], name: parts.slice(1).join('/') }
    : { slug, org: '', name: slug };
}

function shortSha(sha: string | null | undefined): string {
  return (sha || '').slice(0, 7) || '—';
}

function formatRelative(ts: string | null | undefined, nowMs = Date.now()): string {
  if (!ts) return 'never';
  const t = Date.parse(ts);
  if (Number.isNaN(t)) return 'never';
  const sec = Math.max(0, Math.floor((nowMs - t) / 1000));
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  const day = Math.floor(hr / 24);
  return `${day}d ago`;
}

function cadenceFromHours(hours: number | null | undefined): RepoView['autoSync'] {
  if (!hours) return 'off';
  if (hours <= 1) return 'hourly';
  if (hours <= 4) return '4h';
  return 'daily';
}

function nextSyncIn(repo: RuleRepository, nowMs = Date.now()): string {
  if (!repo.auto_sync_enabled || !repo.last_synced_at) return '—';
  const last = Date.parse(repo.last_synced_at);
  if (Number.isNaN(last)) return '—';
  const next = last + (repo.sync_interval_hours || 1) * 3600 * 1000;
  const diff = Math.max(0, next - nowMs);
  const min = Math.floor(diff / 60000);
  if (min < 60) return `${min}m`;
  const hr = Math.floor(min / 60);
  return `${hr}h ${min % 60}m`;
}

export function buildRepoView(
  repo: RuleRepository,
  rules: RepositoryRule[],
  upstream: UpdatedRule[],
  nowMs = Date.now(),
): RepoView {
  const { slug, org, name } = deriveSlug(repo);
  const imported = rules.filter((r) => r.is_imported).length;
  const upstreamPaths = new Set(upstream.map((u) => u.file_path));
  // Same precedence as buildRuleView: an upstream change outranks drift.
  const drift = rules.filter(
    (r) => r.is_imported && r.local_drift && !upstreamPaths.has(r.file_path),
  ).length;
  const upstreamModified = upstream.filter((u) => u.change_type === 'modified').length;
  const upstreamDeleted = upstream.filter((u) => u.change_type === 'deleted').length;
  const available = Math.max(0, rules.length - imported);
  const lastSyncResult: RepoView['lastSync']['result'] =
    repo.last_sync_status === 'success'
      ? 'ok'
      : repo.last_sync_status === 'failed'
        ? 'failed'
        : repo.last_sync_status === 'syncing'
          ? 'pending'
          : 'pending';
  return {
    id: repo.id,
    slug,
    org,
    name,
    url: repo.url,
    branch: repo.branch || 'main',
    // The API doesn't surface visibility yet; private GitHub URLs are still
    // treated as public from the UI's POV until that lands.
    visibility: 'public',
    total: repo.rule_count || rules.length,
    counts: {
      available,
      imported,
      needsUpdate: upstreamModified,
      drift,
      deleted: upstreamDeleted,
    },
    lastCommit: { sha: shortSha(repo.last_sync_commit) },
    lastSync: {
      ts: repo.last_synced_at,
      relative: formatRelative(repo.last_synced_at, nowMs),
      result: lastSyncResult,
    },
    nextSync: {
      in: nextSyncIn(repo, nowMs),
      cadence: cadenceFromHours(repo.sync_interval_hours),
    },
    autoSync: cadenceFromHours(repo.sync_interval_hours),
    raw: repo,
  };
}

export function buildRuleView(
  rule: RepositoryRule,
  upstreamByPath: Map<string, UpdatedRule>,
  fallbackCommit: string,
): RepoRuleView {
  const upstream = upstreamByPath.get(rule.file_path);
  // An upstream change (UPDATED / DELETED) outranks local drift: it is the
  // actionable state, and its diff already shows "your → upstream". DRIFT
  // (NAN-5716) is a linked rule edited locally since its import / last
  // upstream update, which the server derives from a content hash.
  const status: RepoRuleStatus = upstream
    ? upstream.change_type === 'deleted'
      ? 'DELETED'
      : 'UPDATED'
    : rule.is_imported
      ? rule.local_drift
        ? 'DRIFT'
        : 'IMPORTED'
      : 'AVAILABLE';
  const source = rule.requires_source_types?.[0] || '—';
  const mitre: string[] = [
    ...(rule.mitre_techniques || []),
    ...(rule.mitre_tactics || []),
  ];
  const name = rule.title?.trim() || rule.file_path.split('/').pop()?.replace(/\.ya?ml$/i, '') || rule.file_path;
  return {
    id: rule.id,
    name,
    desc: rule.description?.trim() || '—',
    path: rule.file_path,
    status,
    severity: normalizeSeverity(rule.severity),
    mitre,
    source,
    destSource: source,
    commit: shortSha(rule.file_sha || fallbackCommit),
    author: '',
    updated: formatRelative(rule.updated_at),
    raw: rule,
    upstream,
  };
}

/**
 * NAN-5716: Dismiss acknowledges an UPSTREAM change, so it is offered only on
 * UPDATED rows. A DRIFT row's change is local; dismissing would do nothing.
 */
export function upstreamDismissOffered(status: RepoRuleStatus): boolean {
  return status === 'UPDATED';
}

/**
 * Where a row's Open / Review / Resolve goes. A DRIFT row opens the upstream
 * merge modal ("your → upstream") to keep or discard the local edits.
 */
export function linkedRuleEditorPath(status: RepoRuleStatus, detectionRuleId: string): string {
  return status === 'DRIFT'
    ? `/rules/editor/${detectionRuleId}?merge=upstream`
    : `/rules/editor/${detectionRuleId}`;
}

export const STATUS_LABEL: Record<RepoRuleStatus, string> = {
  NEW: 'NEW',
  UPDATED: 'UPDATED',
  IMPORTED: 'IMPORTED',
  DRIFT: 'DRIFT',
  DELETED: 'DELETED',
  AVAILABLE: 'AVAILABLE',
};

export interface CategoryCount {
  id: 'all' | 'new' | 'updated' | 'imported' | 'drift' | 'deleted';
  label: string;
  count: number;
}

export function categoryCounts(rules: RepoRuleView[]): CategoryCount[] {
  const byStatus = (s: RepoRuleStatus) => rules.filter((r) => r.status === s).length;
  return [
    { id: 'all', label: 'All', count: rules.length },
    { id: 'new', label: 'New', count: byStatus('NEW') },
    { id: 'updated', label: 'Updates', count: byStatus('UPDATED') },
    { id: 'imported', label: 'Imported', count: byStatus('IMPORTED') },
    { id: 'drift', label: 'Drift', count: byStatus('DRIFT') },
    { id: 'deleted', label: 'Removed', count: byStatus('DELETED') },
  ];
}

// ------------------------------------------------------------------
// NPL source-type synthesis — rewrites `metadata.log_source` (OCSF) and
// legacy `source_type` predicates (`=`, `OR` chains, `IN (...)`) in a
// proposed query before shipping it as `custom_npl`.
// ------------------------------------------------------------------

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function formatSourceValue(value: string, quote?: string): string {
  if (quote === '"' || quote === "'") {
    const escaped = value.replace(/\\/g, '\\\\').replaceAll(quote, `\\${quote}`);
    return `${quote}${escaped}${quote}`;
  }
  if (/^[a-zA-Z0-9_.:-]+$/.test(value)) return value;
  const escaped = value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return `"${escaped}"`;
}

/** Apply per-source-type mappings (individual mode). Skips empty / `__skip__`. */
export function applySourceTypeMappings(
  query: string,
  mappings: Record<string, string>,
): string {
  let out = query;
  const activeMappings = Object.entries(mappings).filter(
    ([, replacement]) => Boolean(replacement) && replacement !== '__skip__',
  );
  if (activeMappings.length === 0) return out;

  // 1. Rewrite values inside `metadata.log_source IN (...)` / `source_type IN (...)`.
  const inClauseRe = /\b(metadata\.log_source|source_type)\s+IN\s*\(([^)]*)\)/gi;
  out = out.replace(inClauseRe, (_full, field: string, listBody: string) => {
    const mappedItems = listBody.split(',').map((rawItem) => {
      const m = rawItem.match(/^(\s*)(["']?)([^"']+?)\2(\s*)$/);
      if (!m) return rawItem;
      const [, lead, quote, val, trail] = m;
      const entry = activeMappings.find(
        ([orig]) => orig.toLowerCase() === val.trim().toLowerCase(),
      );
      if (!entry) return rawItem;
      return `${lead}${formatSourceValue(entry[1], quote || undefined)}${trail}`;
    });
    return `${field} IN (${mappedItems.join(',')})`;
  });

  // 2. Rewrite `metadata.log_source=<val>` and legacy `source_type=<val>` predicates.
  for (const [original, replacement] of activeMappings) {
    const esc = escapeRegExp(original);
    const dqRe = new RegExp(`\\b(metadata\\.log_source|source_type)\\s*=\\s*"${esc}"`, 'gi');
    const sqRe = new RegExp(`\\b(metadata\\.log_source|source_type)\\s*=\\s*'${esc}'`, 'gi');
    const bareRe = new RegExp(
      `\\b(metadata\\.log_source|source_type)\\s*=\\s*${esc}(?![a-zA-Z0-9_.-])`,
      'gi',
    );
    out = out
      .replace(dqRe, (_m, field: string) => `${field}=${formatSourceValue(replacement, '"')}`)
      .replace(sqRe, (_m, field: string) => `${field}=${formatSourceValue(replacement, "'")}`)
      .replace(bareRe, (_m, field: string) => `${field}=${formatSourceValue(replacement)}`);
  }
  return out;
}

/** Collapse `metadata.log_source` / `source_type` OR-chains or IN-lists to a single value. */
export function applyMergedSourceType(query: string, merged: string): string {
  if (!merged) return query;
  const formatted = formatSourceValue(merged);

  // 1. `metadata.log_source IN (...)` or `source_type IN (...)`
  const inChain = /\(?\b(metadata\.log_source|source_type)\s+IN\s*\([^)]*\)\)?/gi;
  let out = query.replace(inChain, (_m, field: string) => `${field}=${formatted}`);
  if (out !== query) return out;

  // 2. OR-chain of `metadata.log_source=...` / `source_type=...`
  const chain =
    /\(?\b(metadata\.log_source|source_type)\s*=\s*["']?[a-zA-Z0-9_.:-]+["']?(?:\s+OR\s+(?:metadata\.log_source|source_type)\s*=\s*["']?[a-zA-Z0-9_.:-]+["']?)+\)?/gi;
  out = query.replace(chain, (_m, field: string) => `${field}=${formatted}`);
  if (out !== query) return out;

  // 3. Fallback: single predicate (replace only the first occurrence so downstream pipes stay intact).
  const single = /\b(metadata\.log_source|source_type)\s*=\s*["']?[a-zA-Z0-9_.:-]+["']?/i;
  return query.replace(single, (_m, field: string) => `${field}=${formatted}`);
}

/** Pick a folder label for a file path: `windows/process_creation/foo.yml` → `windows/process_creation`. */
export function folderOf(filePath: string): string {
  const parts = filePath.split('/');
  return parts.length > 1 ? parts.slice(0, -1).join('/') : '';
}
