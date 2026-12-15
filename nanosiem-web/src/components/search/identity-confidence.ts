// SPDX-License-Identifier: AGPL-3.0-or-later

import type {
  IdentityCandidateDto,
  IdentityConfidenceLevel,
  IdentityResolveResponse,
  IdentitySourceProvenance,
} from '@/lib/api/types';

export const IDENTITY_CONFIDENCE_STYLES: Record<string, string> = {
  high: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30',
  medium: 'bg-yellow-500/15 text-amber-700 dark:text-yellow-400 border-yellow-500/30',
  low: 'bg-orange-500/15 text-orange-700 dark:text-orange-400 border-orange-500/30',
  ambiguous: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/40',
  stale: 'bg-muted text-muted-foreground border-border',
  none: 'bg-muted text-muted-foreground border-border',
};

const SOURCE_LABELS: Record<string, string> = {
  dhcp: 'DHCP',
  fdr_aidmaster: 'FDR aidmaster',
  edr_observed: 'EDR observed',
  auth_observed: 'Auth observed',
  network_observed: 'Network observed',
  static_asset: 'Static asset',
};

export interface IdentityGuardSummary {
  identity_source?: IdentitySourceProvenance | null;
  source?: string | null;
  identity_confidence?: IdentityConfidenceLevel | null;
  confidence?: IdentityConfidenceLevel | null;
  reassignment_suspected?: boolean;
  identity_gap_secs?: number | null;
  identity_candidates?: IdentityCandidateDto[];
}

export interface ResolvedIdentityView extends IdentityGuardSummary {
  ip: string;
  hostname?: string;
  user?: string;
  fqdn?: string;
  display_name?: string;
  department?: string;
  email?: string;
  title?: string;
  observed_at?: string;
}

/** Human-readable provenance label (`dhcp` vs `fdr_aidmaster` / `edr_observed` / `auth_observed`). */
export function formatIdentitySource(source?: string | null): string {
  if (!source) return '';
  const key = source.trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(SOURCE_LABELS, key)) {
    return SOURCE_LABELS[key];
  }
  return source;
}

/** Format a non-zero gap in seconds concisely (e.g. `45s`, `10m (600s)`, `1h 5m`). */
export function formatGapSecs(gapSecs?: number | null): string | null {
  if (typeof gapSecs !== 'number' || !Number.isFinite(gapSecs) || gapSecs <= 0) {
    return null;
  }
  const secs = Math.round(gapSecs);
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  const remSecs = secs % 60;
  if (mins < 60) {
    return remSecs > 0 ? `${mins}m ${remSecs}s (${secs}s)` : `${mins}m (${secs}s)`;
  }
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return remMins > 0 ? `${hrs}h ${remMins}m (${secs}s)` : `${hrs}h (${secs}s)`;
}

/** True when the non-DHCP IP reassignment confidence guard flagged overlap or ambiguity. */
export function isReassignmentWarning(info: IdentityGuardSummary): boolean {
  return (
    Boolean(info.reassignment_suspected) ||
    info.identity_confidence === 'ambiguous' ||
    info.confidence === 'ambiguous'
  );
}

/**
 * Normalize either the canonical flat `nanosiem-search` `/api/identity/resolve`
 * payload OR the legacy nested `{ ip, match }` payload into one shape.
 */
export function normalizeIdentityResolve(
  resp?: IdentityResolveResponse | null,
): ResolvedIdentityView | null {
  if (!resp) return null;
  const legacy = resp.match;
  const hostname = resp.hostname ?? legacy?.hostname;
  const user = resp.user ?? legacy?.user;
  const confidence =
    resp.identity_confidence ??
    resp.confidence ??
    legacy?.identity_confidence ??
    legacy?.confidence;
  const candidates = resp.identity_candidates ?? legacy?.identity_candidates ?? [];
  const reassignmentSuspected = Boolean(
    resp.reassignment_suspected ?? legacy?.reassignment_suspected,
  );

  const hasAnyIdentity =
    Boolean(hostname) ||
    Boolean(user) ||
    candidates.length > 0 ||
    reassignmentSuspected ||
    (confidence != null && confidence !== 'none');

  if (!hasAnyIdentity) return null;

  return {
    ip: resp.ip,
    hostname,
    user,
    fqdn: resp.fqdn ?? legacy?.fqdn,
    display_name: resp.display_name ?? legacy?.display_name,
    department: resp.department ?? legacy?.department,
    email: resp.email ?? legacy?.email,
    title: resp.title ?? legacy?.title,
    observed_at: resp.observed_at ?? legacy?.observed_at ?? legacy?.last_seen,
    source: resp.source ?? legacy?.source,
    identity_source: resp.identity_source ?? legacy?.identity_source,
    confidence: resp.confidence ?? legacy?.confidence ?? confidence ?? 'none',
    identity_confidence:
      resp.identity_confidence ?? legacy?.identity_confidence ?? confidence ?? 'none',
    reassignment_suspected: reassignmentSuspected,
    identity_gap_secs: resp.identity_gap_secs ?? legacy?.identity_gap_secs,
    identity_candidates: candidates,
  };
}

/** Parse an arbitrary cell value into `IdentityCandidateDto[]` when valid. */
export function parseIdentityCandidates(raw: unknown): IdentityCandidateDto[] {
  let list: unknown = raw;
  if (typeof raw === 'string' && raw.trim().startsWith('[')) {
    try {
      list = JSON.parse(raw);
    } catch {
      return [];
    }
  }
  if (!Array.isArray(list)) return [];
  const out: IdentityCandidateDto[] = [];
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    if (
      typeof obj.identity_source !== 'string' &&
      typeof obj.hostname !== 'string' &&
      typeof obj.user !== 'string'
    ) {
      continue;
    }
    out.push({
      hostname: typeof obj.hostname === 'string' ? obj.hostname : undefined,
      user: typeof obj.user === 'string' ? obj.user : undefined,
      source: typeof obj.source === 'string' ? obj.source : undefined,
      identity_source: typeof obj.identity_source === 'string' ? obj.identity_source : 'unknown',
      priority: typeof obj.priority === 'number' ? obj.priority : 0,
      valid_from_ms: typeof obj.valid_from_ms === 'number' ? obj.valid_from_ms : 0,
      valid_to_ms: typeof obj.valid_to_ms === 'number' ? obj.valid_to_ms : 0,
      gap_secs: typeof obj.gap_secs === 'number' ? obj.gap_secs : 0,
    });
  }
  return out;
}

/**
 * Extract `| resolve_identity` guard fields from a search result row
 * (checks unprefixed, `src_identity_*`, and `dest_identity_*` / `dst_identity_*`).
 */
export function extractRowIdentityGuards(
  fields: Record<string, unknown>,
): Array<{ scope: string; guard: IdentityGuardSummary }> {
  const prefixes = [
    { scope: 'identity', prefix: '' },
    { scope: 'src', prefix: 'src_' },
    { scope: 'dest', prefix: 'dest_' },
    { scope: 'dst', prefix: 'dst_' },
  ];
  const results: Array<{ scope: string; guard: IdentityGuardSummary }> = [];
  const seenKey = new Set<string>();

  for (const { scope, prefix } of prefixes) {
    const confidence = fields[`${prefix}identity_confidence`];
    const source = fields[`${prefix}identity_source`];
    const suspected =
      fields[`${prefix}reassignment_suspected`] ??
      fields[`${prefix}identity_reassignment_suspected`];
    const gap = fields[`${prefix}identity_gap_secs`];
    const candidates = parseIdentityCandidates(fields[`${prefix}identity_candidates`]);

    const hasSignal =
      typeof confidence === 'string' ||
      typeof source === 'string' ||
      suspected === true ||
      typeof gap === 'number' ||
      candidates.length > 0;

    if (!hasSignal) continue;

    const sig = JSON.stringify([confidence, source, Boolean(suspected), gap, candidates.length]);
    if (seenKey.has(sig)) continue;
    seenKey.add(sig);

    results.push({
      scope,
      guard: {
        identity_confidence:
          typeof confidence === 'string' ? (confidence as IdentityConfidenceLevel) : null,
        identity_source: typeof source === 'string' ? source : null,
        reassignment_suspected: suspected === true,
        identity_gap_secs: typeof gap === 'number' ? gap : null,
        identity_candidates: candidates,
      },
    });
  }

  return results;
}

export function candidateTooltipSummary(candidates: IdentityCandidateDto[]): string {
  return candidates
    .map((c) => {
      const host = c.hostname || c.user || 'unknown';
      const gap = c.gap_secs > 0 ? ` (±${c.gap_secs}s)` : '';
      return `${host} [${c.identity_source}${gap}]`;
    })
    .join(', ');
}
