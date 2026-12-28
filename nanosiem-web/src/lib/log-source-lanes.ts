// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Log-source lanes on the ClickHouse product (main's NAN-3248 module, trimmed
 * by NAN-4922). Main keyed lanes on hosted lake slugs and added read-only rows
 * for platform-managed lanes; neither exists here. A source's lane is its
 * route key (`source_type`), and its activity comes from the connect status.
 */

import type { LogSource } from '@/lib/api';
import type { LogSourceConnectStatus } from '@/lib/api/log-source-connect';

/** Returns true when `vrl` is empty, comments-only, or the `. = .` raw passthrough placeholder. */
export function isPassthroughVrl(vrl?: string | null): boolean {
  if (!vrl) return true;
  const nonComment = vrl
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));
  if (nonComment.length === 0) return true;
  if (nonComment.length > 1) return false;
  return nonComment[0].replace(/\s+/g, '') === '.=.';
}

/**
 * Returns true when `source` has a live, deployed, non-draft, non-passthrough parser (`NAN-6222`).
 * When `parser_vrl` is omitted (e.g. partial fixtures), falls back to `deployed && lifecycle_status !== 'draft'`.
 */
export function hasLiveNonPassthroughParser(
  source: Pick<LogSource, 'deployed'> & Partial<Pick<LogSource, 'lifecycle_status' | 'parser_vrl'>>,
): boolean {
  if (!source.deployed) return false;
  if (source.lifecycle_status === 'draft') return false;
  if (source.parser_vrl !== undefined) {
    return !isPassthroughVrl(source.parser_vrl);
  }
  return true;
}

/** Events arrive (with a bound token) and no live non-passthrough parser is published yet. */
export function receivingWithoutParser(
  source: Pick<LogSource, 'deployed'> & Partial<Pick<LogSource, 'lifecycle_status' | 'parser_vrl'>>,
  status: Pick<LogSourceConnectStatus, 'state' | 'events_24h'> | null | undefined,
): boolean {
  if (!status) return false;
  if (hasLiveNonPassthroughParser(source)) return false;
  return status.state === 'receiving_unparsed' || (!source.deployed && status.events_24h > 0);
}

/**
 * Generic transport names on `LogSource.source_type` that describe delivery
 * transport rather than a vendor/feed slug (mirrors backend
 * `GENERIC_TRANSPORT_*` lists in `backparse_jobs.rs`, `log_source_dependents.rs`,
 * `pipeline_sync.rs`, and `parsers_forge_auto_heal.rs`).
 */
export const GENERIC_TRANSPORT_SOURCE_TYPES = new Set([
  'routed',
  'http',
  'http_json',
  'http_server',
  'syslog',
  'webhook',
  'otlp',
  'kafka',
  'kinesis',
  'pubsub',
  'gcp_pubsub',
  's3',
  'aws_s3',
  'aws_sqs',
  'gcs',
  'azure_event_hub',
  'azure_event_hubs',
  'azure_blob',
  'splunk_hec',
  'hec',
  'vector',
  'file',
  'tcp',
  'udp',
  'generic',
  'custom',
  'unknown',
  'default',
  'raw',
  'json',
]);

/** Strip trailing `_ocsf` suffix (case-insensitive) when present. */
export function canonicalLogSourceSlug(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length > 5 && trimmed.slice(-5).toLowerCase() === '_ocsf') {
    return trimmed.slice(0, -5);
  }
  return trimmed;
}

/**
 * Returns true when `raw` (after stripping any trailing `_ocsf` suffix) is empty
 * or a generic delivery transport sentinel rather than a vendor/feed slug (`NAN-6240`).
 */
export function isGenericTransportSourceType(raw?: string | null): boolean {
  const lower = canonicalLogSourceSlug(raw ?? '').toLowerCase();
  return lower.length === 0 || GENERIC_TRANSPORT_SOURCE_TYPES.has(lower);
}

/**
 * Mirrors Rust `nanosiem_core::vector_naming::safe_name`: non-alphanumerics
 * collapse to `_` and the result is lowercased.
 */
export function safeLogSourceName(name: string): string {
  return name.replace(/[^\p{L}\p{N}]/gu, '_').toLowerCase();
}

/**
 * Like [`safeLogSourceName`], returning `null` when `name` is blank or collapses
 * exclusively to underscores (e.g. punctuation-only names like `"---"` -> `"___"`).
 */
export function safeNonBlankLogSourceName(name?: string | null): string | null {
  if (!name || name.trim().length === 0) return null;
  const safe = safeLogSourceName(name);
  return /[^_]/.test(safe) ? safe : null;
}

function dedupeCaseInsensitive(values: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const val of values) {
    const key = val.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(val);
  }
  return out;
}

/**
 * Every canonical `metadata.log_source` slug the source's events carry:
 * 1. Explicit non-empty `match_values` (a multi-alias source receives under all of them), else
 * 2. Non-generic `source_type` (e.g. `gcp_logging`, `okta_system`), else
 * 3. Canonicalized `safeLogSourceName(source.name)` (matching backend `source_route_keys` /
 *    `claimed_route_keys` fallback for routed/generic-transport sources without `match_values`,
 *    e.g. `ops_nano_mssp_cp` with `source_type: 'routed'`, `match_values: null` — `NAN-6240`), else
 * 4. `source.source_type` as last-resort fallback.
 *
 * Case-insensitively de-duplicated preserving first-seen casing and order, with legacy `*_ocsf`
 * suffixes stripped.
 */
export function effectiveSourceTypes(
  source: Pick<LogSource, 'match_values' | 'source_type' | 'name'>,
): string[] {
  const values = (source.match_values ?? []).map((v) => v.trim()).filter((v) => v.length > 0);
  if (values.length > 0) {
    return dedupeCaseInsensitive(values.map(canonicalLogSourceSlug));
  }
  const st = (source.source_type ?? '').trim();
  if (st.length > 0 && !isGenericTransportSourceType(st)) {
    return [canonicalLogSourceSlug(st)];
  }
  const safe = safeNonBlankLogSourceName(source.name);
  if (safe) {
    return [canonicalLogSourceSlug(safe)];
  }
  return [canonicalLogSourceSlug(st)];
}

/** Primary canonical `metadata.log_source` slug for `source`. */
export function effectiveSourceType(
  source: Pick<LogSource, 'match_values' | 'source_type' | 'name'>,
): string {
  return effectiveSourceTypes(source)[0];
}

/** Subtitle for a log source row: its route key when known, else its match values / canonical slug. */
export function logSourceSlugLabel(
  source: Pick<LogSource, 'source_type' | 'match_values'> & Partial<Pick<LogSource, 'name'>>,
  status?: Pick<LogSourceConnectStatus, 'route_key'> | null,
): string {
  if (status?.route_key) return status.route_key;
  const matchValues = (source.match_values ?? []).map((v) => v.trim()).filter((v) => v.length > 0);
  if (matchValues.length > 0) return matchValues.join(', ');
  if (isGenericTransportSourceType(source.source_type)) {
    const safe = safeNonBlankLogSourceName(source.name);
    if (safe) return canonicalLogSourceSlug(safe);
  }
  return source.source_type;
}

/** Chart series that are not ingested sources, with the label the legend shows. */
export const INTERNAL_SERIES: Record<string, { label: string; title: string }> = {
  detection_signal: {
    label: 'detection_signal (detection output)',
    title: 'Internal: signals written by the detection engine, not an ingested log source',
  },
};
