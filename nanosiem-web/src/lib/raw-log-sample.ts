// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Shared raw-sample extraction & indexed NanoStore OCSF row guard (NAN-6201).
 *
 * NanoStore Gear-1 excludes `raw_data` from bare `SELECT *` queries unless
 * explicitly projected (`| fields raw_data, message`). If a caller receives an
 * already-indexed OCSF search row (including `class_uid === 0` Base Event rows)
 * without `raw_data`, falling back to `JSON.stringify(event)` would feed
 * flattened OCSF columns (`metadata.*`, `unmapped.*`) into Etch or PIVT and
 * produce broken parsers that miss 100% of real wire logs.
 */

const RAW_SAMPLE_KEYS = ['raw_data', 'message', 'raw_content', 'raw_log'] as const;

/**
 * True when `event` looks like an already-indexed NanoStore/ClickHouse OCSF
 * search row (including `class_uid === 0` Base Event rows) rather than a raw
 * vendor wire log.
 */
export function isIndexedNanoOcsfRow(event: Record<string, unknown>): boolean {
  if (typeof event.class_uid !== 'number') return false;
  if (
    'source_type' in event ||
    'metadata.log_source' in event ||
    'metadata.version' in event ||
    'event_time_ms' in event
  ) {
    return true;
  }
  return Object.keys(event).some((k) => k.startsWith('unmapped.'));
}

/**
 * True when `event` has at least one non-empty, non-null field value
 * (mirrors backend `has_meaningful_json_field` so empty/blank projection
 * rows like `{}` or `{ raw_data: null, message: "  " }` are skipped rather
 * than serialized as bogus JSON samples, `NAN-6201` P1-5).
 */
function hasMeaningfulJsonField(event: Record<string, unknown>): boolean {
  for (const val of Object.values(event)) {
    if (val == null) continue;
    if (typeof val === 'string') {
      if (val.trim().length > 0) return true;
      continue;
    }
    if (Array.isArray(val)) {
      if (val.length > 0) return true;
      continue;
    }
    if (typeof val === 'object') {
      if (hasMeaningfulJsonField(val as Record<string, unknown>)) return true;
      continue;
    }
    return true;
  }
  return false;
}

/**
 * Extract the raw wire log string from a search result row.
 * Prefers `raw_data`, then `message`, `raw_content`, `raw_log` (checking both
 * top-level keys and a nested `event.event` object). Never stringifies an
 * already-indexed NanoStore OCSF row or an empty/null projection row as a raw sample.
 */
export function extractRawLogSample(event: Record<string, unknown>): string {
  const nested =
    event.event && typeof event.event === 'object' && !Array.isArray(event.event)
      ? (event.event as Record<string, unknown>)
      : null;
  // Check each key by priority across top-level AND nested `event` so
  // `event.raw_data` ALWAYS wins over a top-level summary `message`.
  for (const key of RAW_SAMPLE_KEYS) {
    const val = event[key];
    if (typeof val === 'string' && val.trim()) return val.trim();
    if (nested) {
      const nestedVal = nested[key];
      if (typeof nestedVal === 'string' && nestedVal.trim()) return nestedVal.trim();
    }
  }
  if (isIndexedNanoOcsfRow(event) || !hasMeaningfulJsonField(event)) {
    return '';
  }
  return JSON.stringify(event);
}
