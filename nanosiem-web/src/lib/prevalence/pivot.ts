// SPDX-License-Identifier: AGPL-3.0-or-later
//
// NAN-5704: the /prevalence "Search events" pivot on an OCSF deployment.
//
// A prevalence artifact is an aggregate keyed by VALUE: the OCSF prevalence
// MVs (`ocsf_{hash,domain,ip}_prevalence_summary_*_mv` and the
// source-attributed `*_prevalence_source_ocsf*_mv`) fold several event
// columns into one row per artifact and do not record which column a value
// came from. The pivot therefore searches every column the baseline reads for
// that artifact class. It used to search one concept column (`file.hashes.value`,
// `dst_endpoint.hostname`, `dst_endpoint.ip`), so a rare binary seen only in
// Process Activity, a domain seen only in DNS (`query.hostname`) and an IP
// seen only as a source opened Search on 0 events.
//
// Hashes: the MVs read the `*.file.hashes.sha256` scalars, which have no skip
// index. Each is the sha256 entry of the matching `*.file.hashes.value` array
// (lowercased at ingest, bloom_filter-indexed), so the pivot filters the
// arrays: same events, indexed, and md5/sha1 values match too.
//
// `pivot.test.ts` derives these lists from every prevalence MV in
// clickhouse/ocsf/init.sql and the OCSF migrations, and fails on drift.
// OCSF only: a UDM deployment keeps its schema-field-map pivot (Prevalence.tsx).

import type { PrevalenceArtifactType } from '@/lib/api/types';
import { nplExactEquals, nplLiteral } from '@/lib/npl-quote';
import type { SchemaFieldMap, SemanticField } from '@/lib/schema-fields';

export type LegacyPrevalenceArtifactClass = 'hash' | 'domain' | 'ip';

export type PrevalenceArtifactClass =
  | 'hash'
  | 'domain'
  | 'registered_domain'
  | 'ip'
  | 'src_ip'
  | 'web_src_ip'
  | 'process_name'
  | 'parent_child_process';

/** The OCSF columns the pivot searches for each artifact class (see above). */
export const PREVALENCE_SOURCE_FIELDS: Record<LegacyPrevalenceArtifactClass, readonly string[]> = {
  // The indexed arrays behind `{file,process,actor.process}.file.hashes.sha256`.
  hash: ['file.hashes.value', 'process.file.hashes.value', 'actor.process.file.hashes.value'],
  domain: ['dst_endpoint.hostname', 'query.hostname', 'url.hostname', 'http_request.url.hostname'],
  ip: ['dst_endpoint.ip', 'src_endpoint.ip'],
};

const REGISTERED_DOMAIN_PIVOT_FIELDS = [
  'query.hostname',
  'http_request.url.hostname',
  'dst_endpoint.domain',
  'dst_endpoint.hostname',
] as const;

const PROCESS_EXACT_FIELDS = ['process.name', 'process.file.name'] as const;
const PROCESS_PATH_FIELDS = ['process.name', 'process.file.path'] as const;

const PARENT_PROCESS_EXACT_FIELDS = [
  'process.parent_process.name',
  'process.parent_process.file.name',
  'actor.process.name',
  'actor.process.file.name',
] as const;
const PARENT_PROCESS_PATH_FIELDS = [
  'process.parent_process.name',
  'process.parent_process.file.path',
  'actor.process.name',
  'actor.process.file.path',
] as const;

/** Strip nPL wildcard metacharacters (`*`, `?`) from untrusted artifact values
 *  before interpolating them into a wildcard pattern template. */
function sanitizeWildcardValue(value: string): string {
  return value.replace(/[*?]/g, '');
}

// Build `field="<prefix><safeValue><suffix>"` or `null` when stripping wildcard
// metacharacters leaves no payload (avoiding degenerate empty-payload wildcards
// that would match every row).
function nplWildcardEquals(
  field: string,
  prefix: string,
  value: string,
  suffix = '',
): string | null {
  const safe = sanitizeWildcardValue(value);
  if (!safe) return null;
  return `${field}=${nplLiteral(`${prefix}${safe}${suffix}`).literal}`;
}

function buildProcessPivotClauses(
  exactFields: readonly string[],
  pathFields: readonly string[],
  basename: string,
): string {
  const clauses: string[] = [];
  const exactSet = new Set<string>(exactFields);
  for (const field of exactFields) {
    clauses.push(nplExactEquals(field, basename));
  }
  for (const field of pathFields) {
    if (!exactSet.has(field)) {
      clauses.push(nplExactEquals(field, basename));
    }
    const winSuffix = nplWildcardEquals(field, '*\\', basename);
    if (winSuffix) clauses.push(winSuffix);
    const posixSuffix = nplWildcardEquals(field, '*/', basename);
    if (posixSuffix) clauses.push(posixSuffix);
  }
  return `(${clauses.join(' OR ')})`;
}

function buildWebSrcIpPivot(artifact: string): string {
  const webEventClause =
    '(class_uid=4002 OR http_request.http_method=* OR http_request.url.hostname=* OR http_request.x_forwarded_for=*)';
  const srcClause = `(${webEventClause} AND ${nplExactEquals('src_endpoint.ip', artifact)})`;

  const xffClauses: string[] = [nplExactEquals('http_request.x_forwarded_for', artifact)];
  const boundedPatterns: Array<[string, string]> = [
    ['', ',*'],
    ['*, ', ''],
    ['*, ', ',*'],
    ['*,', ''],
    ['*,', ',*'],
  ];
  for (const [prefix, suffix] of boundedPatterns) {
    const clause = nplWildcardEquals('http_request.x_forwarded_for', prefix, artifact, suffix);
    if (clause) xffClauses.push(clause);
  }
  // Match JSON-array-stringified XFF (e.g. '["1.2.3.4", "10.0.0.5"]') using quote bounds
  // so 1.2.3.4 never matches 1.2.3.40 or 11.2.3.4.
  const safe = sanitizeWildcardValue(artifact);
  if (safe && !safe.includes('"') && !safe.includes("'")) {
    const jsonBounded = nplWildcardEquals('http_request.x_forwarded_for', '*"', safe, '"*');
    if (jsonBounded) xffClauses.push(jsonBounded);
  }

  return `(${srcClause} OR ${xffClauses.join(' OR ')})`;
}

/** The artifact class of a prevalence `artifact_type`. */
export function prevalenceArtifactClass(type: PrevalenceArtifactType | string): PrevalenceArtifactClass {
  if (type === 'hash' || type.startsWith('hash_')) return 'hash';
  if (type === 'registered_domain') return 'registered_domain';
  if (type === 'src_ip') return 'src_ip';
  if (type === 'web_src_ip') return 'web_src_ip';
  if (type === 'process_name' || type === 'process') return 'process_name';
  if (type === 'parent_child_process' || type === 'parent_child') return 'parent_child_process';
  if (type === 'ip' || type.startsWith('ip_address')) return 'ip';
  return 'domain';
}

/**
 * nPL filter matching `artifact` in every column the baseline counted it from:
 * a parenthesized OR/AND group (safe to AND with other terms).
 */
export function prevalencePivotFilter(type: PrevalenceArtifactType | string, artifact: string): string {
  const cls = prevalenceArtifactClass(type);
  switch (cls) {
    case 'hash':
    case 'domain':
    case 'ip': {
      const cols = PREVALENCE_SOURCE_FIELDS[cls];
      return `(${cols.map((c) => nplExactEquals(c, artifact)).join(' OR ')})`;
    }
    case 'registered_domain': {
      const clauses = REGISTERED_DOMAIN_PIVOT_FIELDS.flatMap((c) => {
        const sub = nplWildcardEquals(c, '*.', artifact);
        return sub ? [sub, nplExactEquals(c, artifact)] : [nplExactEquals(c, artifact)];
      });
      return `(${clauses.join(' OR ')})`;
    }
    case 'src_ip':
      return nplExactEquals('src_endpoint.ip', artifact);
    case 'web_src_ip':
      return buildWebSrcIpPivot(artifact);
    case 'process_name':
      return buildProcessPivotClauses(PROCESS_EXACT_FIELDS, PROCESS_PATH_FIELDS, artifact);
    case 'parent_child_process': {
      const idx = artifact.indexOf('->');
      if (idx > 0 && idx < artifact.length - 2) {
        const parent = artifact.slice(0, idx).trim();
        const child = artifact.slice(idx + 2).trim();
        if (parent && child) {
          const parentClause = buildProcessPivotClauses(
            PARENT_PROCESS_EXACT_FIELDS,
            PARENT_PROCESS_PATH_FIELDS,
            parent,
          );
          const childClause = buildProcessPivotClauses(
            PROCESS_EXACT_FIELDS,
            PROCESS_PATH_FIELDS,
            child,
          );
          return `(${parentClause} AND ${childClause})`;
        }
      }
      return buildProcessPivotClauses(PROCESS_EXACT_FIELDS, PROCESS_PATH_FIELDS, artifact);
    }
  }
}

/** The Search time preset for a /prevalence window (`1h`, `24h`, `7d`, `30d`). */
const WINDOW_PRESETS: Record<string, string> = {
  '1h': 'Last hour',
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
  '30d': 'Last 30 days',
};

/**
 * The `/search#…` fragment for the pivot: the filter plus the prevalence
 * page's window, so Search covers the period the counts were taken over
 * instead of its own default (Last hour).
 */
export function prevalencePivotFragment(
  type: PrevalenceArtifactType | string,
  artifact: string,
  window: string,
): string {
  const params = new URLSearchParams();
  params.set('q', prevalencePivotFilter(type, artifact));
  const preset = WINDOW_PRESETS[window];
  if (preset) params.set('time', preset);
  return params.toString();
}

/**
 * The `/search#…` fragment for a /prevalence "Search events" click under the
 * deployment's schema. OCSF: the multi-column pivot above, over the page's
 * window. Legacy UDM: unchanged from NAN-4903 (one concept column, Search's
 * own time range); no UDM behavior is added here.
 */
export function prevalenceDrilldownFragment(
  fields: Pick<SchemaFieldMap, 'isOcsf' | 'filter'>,
  type: PrevalenceArtifactType | string,
  artifact: string,
  window: string,
): string {
  if (fields.isOcsf) return prevalencePivotFragment(type, artifact, window);
  const cls = prevalenceArtifactClass(type);
  const key: SemanticField =
    cls === 'hash'
      ? 'fileHash'
      : cls === 'ip'
        ? 'destIp'
        : cls === 'src_ip' || cls === 'web_src_ip'
          ? 'srcIp'
          : cls === 'process_name' || cls === 'parent_child_process'
            ? 'processName'
            : 'destHost';
  return `q=${encodeURIComponent(fields.filter(key, artifact))}`;
}
